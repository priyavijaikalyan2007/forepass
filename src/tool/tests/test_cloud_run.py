# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 76691089-fb99-4040-9914-04f88edca613
# Created: 2026

# COMPONENT: ForePassCloudRunTests
# PURPOSE: Verifies each rule of the Cloud Run service file check on planted service files.
# RELATES: [[ForePassCloudRunCheck]]
# FLOW: pytest -> check_service / CloudRunRunner.run -> SARIF findings

"""Tests for the Cloud Run service file check."""

import textwrap
from pathlib import Path

import pytest
import yaml

from forepass.core import output_layout
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import cloud_run as cr

# A service with none of the defects: a named account, a pinned image, a secret by reference,
# private ingress, and room for three instances.
_CLEAN = """\
apiVersion: serving.knative.dev/v1
kind: Service
metadata:
  name: idp
  annotations:
    run.googleapis.com/ingress: internal-and-cloud-load-balancing
    run.googleapis.com/maxScale: '3'
spec:
  template:
    metadata:
      annotations:
        autoscaling.knative.dev/maxScale: '3'
    spec:
      serviceAccountName: idp-runtime@example-project.iam.gserviceaccount.com
      containers:
      - name: keycloak
        image: quay.io/keycloak/keycloak@sha256:0000000000000000000000000000000000000000000000000000000000000000
        args: [start, --optimized]
        env:
        - name: KC_HOSTNAME
          value: https://sign-in.example.com
        - name: KC_HOSTNAME_STRICT
          value: 'false'
        - name: KC_LOG_LEVEL
          value: info,org.keycloak.events:debug
        - name: KC_DB_PASSWORD
          valueFrom:
            secretKeyRef:
              name: db-password
              key: latest
"""

_SECRET_VALUE = "planted-not-a-real-password"


def _service(text: str) -> yaml.MappingNode:
    node = yaml.compose(textwrap.dedent(text), Loader=yaml.SafeLoader)
    assert isinstance(node, yaml.MappingNode)
    return node


def _rules(text: str) -> list[str]:
    return sorted(finding.rule_id for finding in cr.check_service("service.yaml", _service(text)))


def _findings(text: str, rule: str) -> list:
    return [finding for finding in cr.check_service("service.yaml", _service(text)) if finding.rule_id == rule]


def test_a_clean_service_has_no_finding() -> None:
    assert _rules(_CLEAN) == []


def test_a_plain_secret_value_is_an_error_that_never_shows_the_value() -> None:
    text = _CLEAN.replace(
        "        - name: KC_DB_PASSWORD\n          valueFrom:\n            secretKeyRef:\n"
        "              name: db-password\n              key: latest\n",
        f"        - name: KC_DB_PASSWORD\n          value: {_SECRET_VALUE}\n",
    )
    [finding] = _findings(text, cr.RULE_PLAIN_SECRET)
    assert finding.level == "error"
    assert finding.start_line == text.splitlines().index(f"          value: {_SECRET_VALUE}") + 1
    assert "KC_DB_PASSWORD" in finding.message
    assert _SECRET_VALUE not in finding.message
    assert _SECRET_VALUE not in (finding.fingerprint_key or "")


@pytest.mark.parametrize(
    ("name", "secret"),
    [
        ("KC_DB_PASSWORD", True),
        ("CLIENT_SECRET", True),
        ("GITHUB_TOKEN", True),
        ("STRIPE_API_KEY", True),
        ("SESSION_HMAC_KEY", True),
        ("smtp-password", True),
        ("TOKEN_LIFESPAN", False),
        ("SECRET_NAME", False),
        ("KC_HTTPS_CERTIFICATE_KEY_FILE", False),
        ("CACHE_KEY", False),
        ("KEYCLOAK_ADMIN", False),
    ],
)
def test_a_secret_name_ends_in_a_secret_word(name: str, secret: bool) -> None:
    assert cr.is_secret_name(name) is secret


def test_an_empty_secret_value_is_not_a_finding() -> None:
    text = _CLEAN.replace(
        "        - name: KC_HOSTNAME\n",
        "        - name: SMTP_PASSWORD\n          value: ''\n        - name: KC_HOSTNAME\n",
    )
    assert _findings(text, cr.RULE_PLAIN_SECRET) == []


def test_a_bootstrap_admin_is_one_finding_for_the_container() -> None:
    text = _CLEAN.replace(
        "        - name: KC_HOSTNAME\n",
        "        - name: KC_BOOTSTRAP_ADMIN_USERNAME\n          value: admin\n"
        "        - name: KC_BOOTSTRAP_ADMIN_PASSWORD\n          valueFrom:\n            secretKeyRef:\n"
        "              name: admin-password\n              key: latest\n"
        "        - name: KC_HOSTNAME\n",
    )
    [finding] = _findings(text, cr.RULE_BOOTSTRAP_ADMIN)
    assert "KC_BOOTSTRAP_ADMIN_USERNAME, KC_BOOTSTRAP_ADMIN_PASSWORD" in finding.message
    assert finding.start_line == text.splitlines().index("          value: admin") + 1
    # The password comes from a secret, so it is not a plain secret.
    assert _findings(text, cr.RULE_PLAIN_SECRET) == []


def test_the_old_keycloak_admin_variables_count_as_a_bootstrap_admin() -> None:
    text = _CLEAN.replace(
        "        - name: KC_HOSTNAME\n",
        f"        - name: KEYCLOAK_ADMIN_PASSWORD\n          value: {_SECRET_VALUE}\n        - name: KC_HOSTNAME\n",
    )
    assert _rules(text) == [cr.RULE_BOOTSTRAP_ADMIN, cr.RULE_PLAIN_SECRET]


def test_kcraw_variables_count_as_keycloak_options() -> None:
    text = _CLEAN.replace("        - name: KC_HOSTNAME\n          value: https://sign-in.example.com\n", "")
    text = text.replace("name: KC_HOSTNAME_STRICT", "name: KCRAW_HOSTNAME_STRICT")
    text = text.replace(
        "        - name: KC_LOG_LEVEL\n",
        "        - name: KCRAW_BOOTSTRAP_ADMIN_USERNAME\n          value: admin\n        - name: KC_LOG_LEVEL\n",
    )
    assert _rules(text) == [cr.RULE_BOOTSTRAP_ADMIN, cr.RULE_HOSTNAME]
    [finding] = _findings(text, cr.RULE_HOSTNAME)
    assert "KCRAW_HOSTNAME_STRICT" in finding.message


def test_no_service_account_is_a_default_account_warning() -> None:
    text = _CLEAN.replace("      serviceAccountName: idp-runtime@example-project.iam.gserviceaccount.com\n", "")
    [finding] = _findings(text, cr.RULE_DEFAULT_ACCOUNT)
    assert "names no serviceAccountName" in finding.message
    assert finding.start_line == text.splitlines().index("      containers:") + 1


def test_the_compute_default_account_is_a_warning() -> None:
    text = _CLEAN.replace(
        "idp-runtime@example-project.iam.gserviceaccount.com", "123456789012-compute@developer.gserviceaccount.com"
    )
    [finding] = _findings(text, cr.RULE_DEFAULT_ACCOUNT)
    assert "Compute Engine default service account" in finding.message


@pytest.mark.parametrize(
    ("image", "pinned"),
    [
        ("quay.io/keycloak/keycloak:26.8.3", False),
        ("quay.io/keycloak/keycloak", False),
        ("europe-docker.pkg.dev/p/r/idp:latest@sha256:" + "a" * 64, True),
    ],
)
def test_an_image_by_tag_is_a_warning(image: str, pinned: bool) -> None:
    text = _CLEAN.replace(
        "quay.io/keycloak/keycloak@sha256:0000000000000000000000000000000000000000000000000000000000000000", image
    )
    assert bool(_findings(text, cr.RULE_IMAGE_TAG)) is not pinned


@pytest.mark.parametrize(
    ("ingress", "iap", "noted"),
    [
        ("all", None, True),
        (None, None, True),
        ("internal", None, False),
        ("internal-and-cloud-load-balancing", None, False),
        ("all", "'true'", False),
    ],
)
def test_public_ingress_with_the_invoker_check_off_is_a_note(
    ingress: str | None, iap: str | None, noted: bool
) -> None:
    lines = "    run.googleapis.com/invoker-iam-disabled: 'true'\n"
    if ingress is not None:
        lines += f"    run.googleapis.com/ingress: {ingress}\n"
    if iap is not None:
        lines += f"    run.googleapis.com/iap-enabled: {iap}\n"
    text = _CLEAN.replace("    run.googleapis.com/ingress: internal-and-cloud-load-balancing\n", lines)
    findings = _findings(text, cr.RULE_PUBLIC)
    assert bool(findings) is noted
    if noted:
        assert findings[0].level == "note"
        expected = text.splitlines().index("    run.googleapis.com/invoker-iam-disabled: 'true'") + 1
        assert findings[0].start_line == expected


def test_public_ingress_with_the_invoker_check_on_is_not_a_note() -> None:
    text = _CLEAN.replace("internal-and-cloud-load-balancing", "all")
    assert _findings(text, cr.RULE_PUBLIC) == []


@pytest.mark.parametrize(
    ("service_max", "revision_max", "noted", "line_text"),
    [
        ("'1'", "'3'", True, "    run.googleapis.com/maxScale: '1'"),
        ("1", "'3'", True, "    run.googleapis.com/maxScale: 1"),
        ("'3'", "'1'", True, "        autoscaling.knative.dev/maxScale: '1'"),
        ("'3'", "'3'", False, None),
        ("'0'", "'3'", False, None),
    ],
)
def test_one_instance_at_most_is_a_note(
    service_max: str, revision_max: str, noted: bool, line_text: str | None
) -> None:
    text = _CLEAN.replace("    run.googleapis.com/maxScale: '3'", f"    run.googleapis.com/maxScale: {service_max}")
    text = text.replace(
        "        autoscaling.knative.dev/maxScale: '3'", f"        autoscaling.knative.dev/maxScale: {revision_max}"
    )
    findings = _findings(text, cr.RULE_SINGLE_INSTANCE)
    assert bool(findings) is noted
    if noted:
        assert findings[0].level == "note"
        assert findings[0].start_line == text.splitlines().index(line_text) + 1


@pytest.mark.parametrize(("count", "noted"), [("'1'", True), ("'2'", False), ("'0'", False)])
def test_manual_scaling_with_one_instance_is_a_note(count: str, noted: bool) -> None:
    text = _CLEAN.replace(
        "    run.googleapis.com/maxScale: '3'\n",
        f"    run.googleapis.com/scalingMode: manual\n    run.googleapis.com/manualInstanceCount: {count}\n",
    )
    assert bool(_findings(text, cr.RULE_SINGLE_INSTANCE)) is noted


def test_start_dev_is_an_error() -> None:
    text = _CLEAN.replace("args: [start, --optimized]", "args: [start-dev]")
    [finding] = _findings(text, cr.RULE_START_DEV)
    assert finding.level == "error"


def test_start_dev_of_another_program_is_not_a_finding() -> None:
    text = _CLEAN.replace("quay.io/keycloak/keycloak@sha256:" + "0" * 64, "node@sha256:" + "0" * 64)
    text = text.replace("args: [start, --optimized]", "command: [npm, run, start-dev]")
    for name in ("KC_HOSTNAME_STRICT", "KC_HOSTNAME", "KC_LOG_LEVEL", "KC_DB_PASSWORD"):
        text = text.replace(name, name.removeprefix("KC_"))
    assert _findings(text, cr.RULE_START_DEV) == []


@pytest.mark.parametrize(
    ("hostname", "strict", "found"),
    [
        (None, "'false'", True),
        (None, "false", True),
        ("https://sign-in.example.com", "'false'", False),
        (None, "'true'", False),
    ],
)
def test_hostname_strict_false_without_a_hostname_is_a_warning(hostname: str | None, strict: str, found: bool) -> None:
    text = _CLEAN.replace("          value: 'false'", f"          value: {strict}")
    if hostname is None:
        text = text.replace("        - name: KC_HOSTNAME\n          value: https://sign-in.example.com\n", "")
    assert bool(_findings(text, cr.RULE_HOSTNAME)) is found


def test_an_argument_overrides_a_variable() -> None:
    text = _CLEAN.replace("        - name: KC_HOSTNAME\n          value: https://sign-in.example.com\n", "")
    text = text.replace("args: [start, --optimized]", "args: [start, --hostname-strict=true]")
    assert _findings(text, cr.RULE_HOSTNAME) == []
    text = text.replace("--hostname-strict=true", "--hostname, https://sign-in.example.com")
    assert _findings(text, cr.RULE_HOSTNAME) == []


@pytest.mark.parametrize(
    ("level", "found"),
    [
        ("debug", True),
        ("TRACE", True),
        ("all,org.hibernate:info", True),
        ("info,org.keycloak.events:debug", False),
        ("info", False),
        # Keycloak keeps the first entry of a category, so the first root level counts.
        ("info,debug", False),
        ("debug,info", True),
    ],
)
def test_a_verbose_root_log_level_is_a_warning(level: str, found: bool) -> None:
    text = _CLEAN.replace("value: info,org.keycloak.events:debug", f"value: '{level}'")
    assert bool(_findings(text, cr.RULE_DEBUG_LOG)) is found


def test_a_log_level_argument_is_read() -> None:
    text = _CLEAN.replace("args: [start, --optimized]", "args: [start, --log-level, debug]")
    [finding] = _findings(text, cr.RULE_DEBUG_LOG)
    assert "--log-level" in finding.message


def test_every_rule_has_a_category() -> None:
    rules = [value for name, value in vars(cr).items() if name.startswith("RULE_") and name != "RULE_PREFIX"]
    mapping = categories.CategoryMap()
    assert {rule: mapping.category_of(cr.TOOL_ID, rule) for rule in rules} == {
        cr.RULE_PLAIN_SECRET: "1",
        cr.RULE_IMAGE_TAG: "2",
        cr.RULE_PUBLIC: "13",
        cr.RULE_DEFAULT_ACCOUNT: "14",
        cr.RULE_BOOTSTRAP_ADMIN: "15",
        cr.RULE_START_DEV: "15",
        cr.RULE_HOSTNAME: "15",
        cr.RULE_DEBUG_LOG: "15",
        cr.RULE_SINGLE_INSTANCE: "16",
    }


def _context(tmp_path: Path, target: Path) -> base.RunnerContext:
    return base.RunnerContext(
        target_path=target, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )


def test_the_runner_skips_a_target_without_a_service_file(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "compose.yaml").write_text("services: {}\n")
    result = cr.CloudRunRunner().run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.SKIPPED


def test_the_runner_reads_every_document_and_skips_build_output(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "deploy").mkdir(parents=True)
    (target / "node_modules" / "pkg").mkdir(parents=True)
    other = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"
    unpinned = _CLEAN.replace("@sha256:" + "0" * 64, ":26.8.3")
    (target / "deploy" / "service.yaml").write_text(other + "---\n" + unpinned)
    (target / "node_modules" / "pkg" / "service.yaml").write_text(unpinned)
    (target / "deploy" / "template.yaml").write_text("apiVersion: serving.knative.dev/v1\nkind: {{ kind }\n")
    result = cr.CloudRunRunner().run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.RAN
    assert "1 service(s)" in result.message and "could not parse 1 file(s)" in result.message
    [run] = result.sarif["runs"]
    [entry] = run["results"]
    assert entry["ruleId"] == cr.RULE_IMAGE_TAG
    location = entry["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "deploy/service.yaml"
    assert location["region"]["startLine"] == (other + "---\n" + unpinned).splitlines().index(
        "        image: quay.io/keycloak/keycloak:26.8.3"
    ) + 1


def test_a_server_export_is_read_without_its_status(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    exported = _CLEAN.replace(
        "  name: idp\n", "  name: idp\n  uid: 0f0f\n  resourceVersion: AAA\n  generation: 4\n"
    ) + "status:\n  url: https://idp.example.com\n  conditions:\n  - type: Ready\n    status: 'True'\n"
    (target / "service.yaml").write_text(exported)
    result = cr.CloudRunRunner().run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.RAN
    assert result.sarif["runs"][0]["results"] == []


def test_a_template_that_does_not_parse_is_named_in_the_skip(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "service.yaml").write_text("apiVersion: serving.knative.dev/v1\nkind: {{ kind }\n")
    result = cr.CloudRunRunner().run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "1 file(s) name serving.knative.dev but do not parse" in result.message


def test_a_deeply_nested_file_does_not_stop_the_run(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "deep.yaml").write_text("# serving.knative.dev\n" + "[" * 100000 + "]" * 100000 + "\n")
    (target / "service.yaml").write_text(_CLEAN)
    result = cr.CloudRunRunner().run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.RAN
    assert "could not parse 1 file(s)" in result.message
