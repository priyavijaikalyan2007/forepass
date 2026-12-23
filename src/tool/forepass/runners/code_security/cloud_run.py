# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6a5d1262-9b6b-4a7c-9d45-bb7d21656224
# Created: 2026

# COMPONENT: ForePassCloudRunCheck
# PURPOSE: Checks Cloud Run service files, which are Knative Services, in-process.
# RELATES: [[ForePassRunner]] [[ForePassCategories]] [[ForePassJavaPropertiesCheck]]
# FLOW: code track -> CloudRunRunner.run -> compose each YAML document in-process -> SARIF
# SECURITY: Reads the target without changing it, in-process, and runs nothing. A service file can
#           hold a password, so a finding names the variable and the line, never a value.

"""The Cloud Run service file check.

`gcloud run services replace` reads a Knative `Service` in YAML. KICS reads
such a file as a Kubernetes pod, and Cloud Run accepts only some Kubernetes
fields, so ForePass checks the file itself. Each rule reads the fields that
Google's reference for the service file documents:

- `cloud-run.plain-secret`, an error: a variable whose name says it holds a
  secret, given as a plain `value` instead of through `secretKeyRef`.
- `cloud-run.bootstrap-admin`, a warning: a Keycloak bootstrap admin in the
  environment. Keycloak uses it only when it creates the master realm.
- `cloud-run.default-service-account`, a warning: no `serviceAccountName`, or
  the Compute Engine default service account.
- `cloud-run.image-not-pinned`, a warning: an image named by tag, not digest.
- `cloud-run.public-without-invoker-check`, a note: ingress from the internet
  with the invoker IAM check off and no IAP.
- `cloud-run.single-instance`, a note: at most one instance, so no failover.
- `cloud-run.keycloak-start-dev`, an error: Keycloak run with `start-dev`.
- `cloud-run.keycloak-hostname-not-strict`, a warning: `hostname-strict` false
  with no hostname set, so Keycloak builds its URLs from request headers.
- `cloud-run.keycloak-debug-log`, a warning: a root log level of `debug`,
  `trace`, or `all`.

A file that `gcloud run services describe` wrote also holds server fields,
such as `status` and `uid`. The check reads none of them.
"""

import os
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

from forepass.core import sarif
from forepass.runners import base, exclusions
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "cloud-run"
RULE_PREFIX = "cloud-run."
RULE_PLAIN_SECRET = RULE_PREFIX + "plain-secret"
RULE_BOOTSTRAP_ADMIN = RULE_PREFIX + "bootstrap-admin"
RULE_DEFAULT_ACCOUNT = RULE_PREFIX + "default-service-account"
RULE_IMAGE_TAG = RULE_PREFIX + "image-not-pinned"
RULE_PUBLIC = RULE_PREFIX + "public-without-invoker-check"
RULE_SINGLE_INSTANCE = RULE_PREFIX + "single-instance"
RULE_START_DEV = RULE_PREFIX + "keycloak-start-dev"
RULE_HOSTNAME = RULE_PREFIX + "keycloak-hostname-not-strict"
RULE_DEBUG_LOG = RULE_PREFIX + "keycloak-debug-log"

_INFO_URI = "https://cloud.google.com/run/docs/reference/yaml/v1"
_MAX_FILE_BYTES = 2 * 1024 * 1024
_YAML_SUFFIXES = (".yaml", ".yml")
_API_VERSION = "serving.knative.dev/v1"
_MARKER = "serving.knative.dev"

# The service annotations of Google's reference.
_INGRESS = "run.googleapis.com/ingress"
_INVOKER_DISABLED = "run.googleapis.com/invoker-iam-disabled"
_IAP_ENABLED = "run.googleapis.com/iap-enabled"
_SERVICE_MAX = "run.googleapis.com/maxScale"
_SCALING_MODE = "run.googleapis.com/scalingMode"
_MANUAL_COUNT = "run.googleapis.com/manualInstanceCount"
# The revision annotation of Google's reference, in the template.
_REVISION_MAX = "autoscaling.knative.dev/maxScale"

# Cloud Run's default identity is the Compute Engine default service account, PROJECT_NUMBER-compute@...
_DEFAULT_ACCOUNT = re.compile(r"^\d+-compute@developer\.gserviceaccount\.com$")

# Keycloak reads an option from a variable with the prefix KC_, or KCRAW_ for a value kept as written.
_KEYCLOAK_PREFIXES = ("KC_", "KCRAW_")
# Keycloak 26.8.3 reads the bootstrap admin from these variables. QuarkusKeycloakApplication still
# reads KEYCLOAK_ADMIN and KEYCLOAK_ADMIN_PASSWORD when the new options are unset.
_BOOTSTRAP_OPTIONS = (
    "BOOTSTRAP_ADMIN_USERNAME",
    "BOOTSTRAP_ADMIN_PASSWORD",
    "BOOTSTRAP_ADMIN_CLIENT_ID",
    "BOOTSTRAP_ADMIN_CLIENT_SECRET",
)
_BOOTSTRAP_VARIABLES = frozenset(
    {prefix + option for prefix in _KEYCLOAK_PREFIXES for option in _BOOTSTRAP_OPTIONS}
    | {"KEYCLOAK_ADMIN", "KEYCLOAK_ADMIN_PASSWORD"}
)
# The last word of a variable name that holds a secret, such as KC_DB_PASSWORD.
_SECRET_WORDS = frozenset(
    {"PASSWORD", "PASSWD", "PWD", "SECRET", "TOKEN", "CREDENTIAL", "CREDENTIALS", "PASSPHRASE", "APIKEY"}
)
# The word before a last word KEY that makes it a secret, such as API_KEY or HMAC_KEY.
_KEY_QUALIFIERS = frozenset({"API", "PRIVATE", "ACCESS", "SECRET", "SIGNING", "ENCRYPTION", "HMAC", "MASTER"})
_NAME_WORDS = re.compile(r"[^A-Z0-9]+")
# Keycloak's log levels, in LoggingOptions.Level. These three log request detail.
_VERBOSE_LEVELS = frozenset({"debug", "trace", "all"})


@dataclass(frozen=True)
class Setting:
    """One Keycloak option, from a variable or an argument.

    Attributes:
        value: The value, as written.
        line: The one-based line of the value.
        source: How the file sets it, such as "KC_HOSTNAME_STRICT" or "--hostname-strict".
    """

    value: str
    line: int
    source: str


class CloudRunRunner:
    """Checks the target's Cloud Run service files in-process."""

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Reads each Knative Service of the target and returns the findings."""
        root = context.target_path.resolve()
        findings: list[sarif.Finding] = []
        services = 0
        unreadable: list[str] = []
        for relative in _candidate_files(root, context.scope):
            documents = _documents(root / relative)
            if documents is None:
                unreadable.append(relative)
                continue
            for document in documents:
                if is_service(document):
                    services += 1
                    findings.extend(check_service(relative, document))
        if not services:
            message = "The target has no Cloud Run service file, so the Cloud Run check did not run."
            if unreadable:
                message = (
                    f"The Cloud Run check read no service. {len(unreadable)} file(s) name {_MARKER} but do not parse"
                    " as YAML, such as a template, so they were not checked."
                )
            # A file that names a service but does not parse may still hold one, so its findings stay not checked.
            return base.no_input(
                base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message),
                frozenset(unreadable),
            )
        message = f"The Cloud Run check read {services} service(s) and reported {len(findings)} finding(s)."
        if unreadable:
            message += f" It could not parse {len(unreadable)} file(s) that name {_MARKER}, such as a template."
        log = sarif.build_log(TOOL_ID, findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=frozenset(unreadable))


def is_service(document: yaml.Node) -> bool:
    """Returns whether a YAML document is a Knative Service, the form of a Cloud Run service file."""
    return (
        isinstance(document, yaml.MappingNode)
        and _text(_get(document, "apiVersion")) == _API_VERSION
        and _text(_get(document, "kind")) == "Service"
    )


def check_service(relative: str, service: yaml.MappingNode) -> list[sarif.Finding]:
    """Returns the findings of one Knative Service.

    Args:
        relative: The file path, relative to the target root.
        service: The document's root node.
    """
    name = _text(_path(service, "metadata", "name")) or "service"
    annotations = _path(service, "metadata", "annotations")
    template = _path(service, "spec", "template")
    template_spec = _get(template, "spec")
    findings = []
    findings.extend(_public_findings(relative, name, annotations))
    findings.extend(_instance_findings(relative, name, annotations, _path(template, "metadata", "annotations")))
    findings.extend(_account_findings(relative, name, service, template_spec))
    containers = _get(template_spec, "containers")
    for container in containers.value if isinstance(containers, yaml.SequenceNode) else []:
        if isinstance(container, yaml.MappingNode):
            findings.extend(_container_findings(relative, name, container))
    return findings


def _public_findings(relative: str, name: str, annotations: yaml.Node | None) -> list[sarif.Finding]:
    """Returns a note when anyone on the internet can call the service."""
    disabled = _get(annotations, _INVOKER_DISABLED)
    if _text(disabled).lower() != "true":
        return []
    # Google's reference: without the annotation, ingress allows any resource on the internet.
    ingress = _text(_get(annotations, _INGRESS)) or "all"
    if ingress != "all" or _text(_get(annotations, _IAP_ENABLED)).lower() == "true":
        return []
    return [
        sarif.Finding(
            rule_id=RULE_PUBLIC,
            message=(
                f"The service '{name}' takes requests from the internet with the invoker IAM check off and"
                " no IAP, so anyone can call it. That is right for a public site or an identity provider. For"
                " a private service, remove run.googleapis.com/invoker-iam-disabled or narrow the ingress."
            ),
            uri=relative,
            start_line=_line(disabled),
            level="note",
            fingerprint_key=f"{RULE_PUBLIC}:{name}",
        )
    ]


def _instance_findings(
    relative: str, name: str, annotations: yaml.Node | None, revision_annotations: yaml.Node | None
) -> list[sarif.Finding]:
    """Returns a note when the service runs at most one instance."""
    mode = _get(annotations, _SCALING_MODE)
    if _text(mode).lower() == "manual":
        count = _get(annotations, _MANUAL_COUNT)
        # A count of 0 stops the service on purpose, so it is not a resilience note.
        if _integer(count) != 1:
            return []
        limit_node = count
    else:
        # A maximum at either level caps the service, so the lower one counts.
        limits = [
            (value, node)
            for node in (_get(annotations, _SERVICE_MAX), _get(revision_annotations, _REVISION_MAX))
            if (value := _integer(node)) is not None and value >= 1
        ]
        if not limits or min(value for value, _ in limits) > 1:
            return []
        limit_node = min(limits, key=lambda pair: pair[0])[1]
    return [
        sarif.Finding(
            rule_id=RULE_SINGLE_INSTANCE,
            message=(
                f"The service '{name}' runs at most one instance, so no other instance takes its requests"
                " while it restarts or fails. Raise the limit if the service needs to stay up."
            ),
            uri=relative,
            start_line=_line(limit_node),
            level="note",
            fingerprint_key=f"{RULE_SINGLE_INSTANCE}:{name}",
        )
    ]


def _account_findings(
    relative: str, name: str, service: yaml.MappingNode, template_spec: yaml.Node | None
) -> list[sarif.Finding]:
    """Returns a warning when the service runs as a default service account."""
    account = _get(template_spec, "serviceAccountName")
    if account is None:
        anchor = template_spec if template_spec is not None else service
        message = (
            f"The service '{name}' names no serviceAccountName. Cloud Run then runs it as the Compute Engine"
            " default service account, and Knative as the namespace's default account. Give it its own"
            " service account with only the roles it needs."
        )
    elif _DEFAULT_ACCOUNT.match(_text(account)):
        anchor = account
        message = (
            f"The service '{name}' runs as the Compute Engine default service account, which Google advises"
            " against. Give it its own service account with only the roles it needs."
        )
    else:
        return []
    return [
        sarif.Finding(
            rule_id=RULE_DEFAULT_ACCOUNT,
            message=message,
            uri=relative,
            start_line=_line(anchor),
            fingerprint_key=f"{RULE_DEFAULT_ACCOUNT}:{name}",
        )
    ]


def _container_findings(relative: str, name: str, container: yaml.MappingNode) -> list[sarif.Finding]:
    """Returns the findings of one container: its image, its variables, and its Keycloak options."""
    label = _text(_get(container, "name")) or "container"
    key = f"{name}:{label}"
    findings = []
    image = _get(container, "image")
    if image is not None and _text(image) and "@sha256:" not in _text(image):
        findings.append(
            sarif.Finding(
                rule_id=RULE_IMAGE_TAG,
                message=(
                    f"The container '{label}' names its image by tag, not by digest, so a later deploy can"
                    " run a different image under the same name. Pin it as image@sha256:<digest>."
                ),
                uri=relative,
                start_line=_line(image),
                fingerprint_key=f"{RULE_IMAGE_TAG}:{key}",
            )
        )
    variables = _variables(container)
    bootstrap = [variable for variable in variables if variable in _BOOTSTRAP_VARIABLES]
    if bootstrap:
        findings.append(
            sarif.Finding(
                rule_id=RULE_BOOTSTRAP_ADMIN,
                message=(
                    f"The container '{label}' sets {', '.join(bootstrap)}. Keycloak uses the bootstrap admin"
                    " only when it creates the master realm, so after the first start it only keeps an admin"
                    " credential in the service. Remove it once the realm exists."
                ),
                uri=relative,
                start_line=_line(variables[bootstrap[0]][0]),
                fingerprint_key=f"{RULE_BOOTSTRAP_ADMIN}:{key}",
            )
        )
    for variable, (value_node, from_secret) in variables.items():
        if not from_secret and is_secret_name(variable) and _text(value_node):
            findings.append(
                sarif.Finding(
                    rule_id=RULE_PLAIN_SECRET,
                    message=(
                        f"The variable {variable} of the container '{label}' holds a plain value, which anyone"
                        " who can read the service's settings can see. Store it in Secret Manager and give"
                        " it through valueFrom.secretKeyRef."
                    ),
                    uri=relative,
                    start_line=_line(value_node),
                    level="error",
                    fingerprint_key=f"{RULE_PLAIN_SECRET}:{key}:{variable}",
                )
            )
    if is_keycloak(container, variables):
        findings.extend(_keycloak_findings(relative, label, key, container, variables))
    return findings


def _keycloak_findings(
    relative: str,
    label: str,
    key: str,
    container: yaml.MappingNode,
    variables: dict[str, tuple[yaml.Node, bool]],
) -> list[sarif.Finding]:
    """Returns the findings of the Keycloak options of one container."""
    arguments = _arguments(container)
    findings = []
    for token, node in arguments:
        if token == "start-dev":
            findings.append(
                sarif.Finding(
                    rule_id=RULE_START_DEV,
                    message=(
                        f"The container '{label}' starts Keycloak with start-dev, its development mode. Keycloak"
                        " says not to start the server with this command in production. Use start."
                    ),
                    uri=relative,
                    start_line=_line(node),
                    level="error",
                    fingerprint_key=f"{RULE_START_DEV}:{key}",
                )
            )
    options = _keycloak_options(variables, arguments)
    strict = options.get("hostname-strict")
    # Keycloak 26.8.3 ignores hostname-strict when a hostname is set: "If hostname is specified,
    # hostname-strict is effectively ignored" (HostnameV2ProviderFactory).
    if strict is not None and strict.value.strip().lower() == "false" and not _set(options.get("hostname")):
        findings.append(
            sarif.Finding(
                rule_id=RULE_HOSTNAME,
                message=(
                    f"The container '{label}' sets {strict.source} to false with no hostname, so Keycloak builds"
                    " the URLs in its pages, tokens, and emails from each request's headers. Set KC_HOSTNAME to"
                    " the public address."
                ),
                uri=relative,
                start_line=strict.line,
                fingerprint_key=f"{RULE_HOSTNAME}:{key}",
            )
        )
    level = options.get("log-level")
    root_level = _root_log_level(level.value) if level is not None else None
    if level is not None and root_level in _VERBOSE_LEVELS:
        findings.append(
            sarif.Finding(
                rule_id=RULE_DEBUG_LOG,
                message=(
                    f"The container '{label}' sets the root log level to {root_level} through {level.source}."
                    " Keycloak's default is info. This level turns on that output for every library of the"
                    " server. Use info, and set a debug level for one category when you need it."
                ),
                uri=relative,
                start_line=level.line,
                fingerprint_key=f"{RULE_DEBUG_LOG}:{key}",
            )
        )
    return findings


def is_secret_name(variable: str) -> bool:
    """Returns whether a variable name says that it holds a secret, such as KC_DB_PASSWORD or API_KEY.

    The secret word must be the last word, so TOKEN_LIFESPAN and SECRET_NAME are not secrets.
    """
    words = [word for word in _NAME_WORDS.split(variable.upper()) if word]
    if not words:
        return False
    if words[-1] in _SECRET_WORDS:
        return True
    return words[-1] == "KEY" and len(words) > 1 and words[-2] in _KEY_QUALIFIERS


def is_keycloak(container: yaml.MappingNode, variables: dict[str, tuple[yaml.Node, bool]]) -> bool:
    """Returns whether a container runs Keycloak: by its image name, by kc.sh, or by a KC_ variable."""
    image = _text(_get(container, "image")).split("@", 1)[0]
    repository = image.rsplit("/", 1)[-1].split(":", 1)[0]
    if "keycloak" in repository.lower():
        return True
    if any(token.endswith("kc.sh") for token, _ in _arguments(container)):
        return True
    return any(name.startswith(_KEYCLOAK_PREFIXES) for name in variables)


def _variables(container: yaml.MappingNode) -> dict[str, tuple[yaml.Node, bool]]:
    """Returns each variable of a container: the node of its value, and whether it comes from a secret.

    For a name given twice, the check reads the last entry.
    """
    env = _get(container, "env")
    result: dict[str, tuple[yaml.Node, bool]] = {}
    for item in env.value if isinstance(env, yaml.SequenceNode) else []:
        name = _text(_get(item, "name"))
        if not name:
            continue
        value_from = _get(item, "valueFrom")
        if value_from is not None:
            secret_ref = _get(value_from, "secretKeyRef")
            result[name] = (secret_ref, True) if secret_ref is not None else (value_from, False)
            continue
        value = _get(item, "value")
        result[name] = (value if value is not None else item, False)
    return result


def _arguments(container: yaml.MappingNode) -> list[tuple[str, yaml.Node]]:
    """Returns each token of a container's command and args, with its node."""
    tokens = []
    for field_name in ("command", "args"):
        node = _get(container, field_name)
        for item in node.value if isinstance(node, yaml.SequenceNode) else []:
            if isinstance(item, yaml.ScalarNode):
                tokens.append((item.value, item))
    return tokens


def _keycloak_options(
    variables: dict[str, tuple[yaml.Node, bool]], arguments: Sequence[tuple[str, yaml.Node]]
) -> dict[str, Setting]:
    """Returns the Keycloak options that the file sets, by option name. An argument wins over a variable.

    Keycloak maps an option such as `hostname-strict` to the variables KC_HOSTNAME_STRICT and
    KCRAW_HOSTNAME_STRICT, and to the argument `--hostname-strict`, written `--hostname-strict=false`
    or `--hostname-strict false`. Keycloak refuses to start when both variables are set.
    """
    options: dict[str, Setting] = {}
    for option in ("hostname", "hostname-strict", "log-level"):
        for prefix in _KEYCLOAK_PREFIXES:
            variable = prefix + option.upper().replace("-", "_")
            if variable in variables and not variables[variable][1]:
                node = variables[variable][0]
                options[option] = Setting(_text(node), _line(node), variable)
    for index, (token, node) in enumerate(arguments):
        if not token.startswith("--"):
            continue
        flag, equals, value = token.partition("=")
        option = flag[2:]
        if option not in ("hostname", "hostname-strict", "log-level"):
            continue
        if not equals:
            if index + 1 >= len(arguments):
                continue
            value, node = arguments[index + 1]
        options[option] = Setting(value, _line(node), flag)
    return options


def _root_log_level(value: str) -> str | None:
    """Returns the root level of a Keycloak log-level value, such as "info,org.keycloak:debug".

    Keycloak 26.8.3 splits the value at each comma. An entry without a colon sets the root level, and
    the first entry for a category wins (LoggingPropertyMappers.parseRootLogLevel).
    """
    for entry in value.split(","):
        entry = entry.strip()
        if entry and ":" not in entry:
            return entry.lower()
    return None


def _set(setting: Setting | None) -> bool:
    """Returns whether a Keycloak option has a value."""
    return setting is not None and bool(setting.value.strip())


def _candidate_files(root: Path, scope: ScanScope) -> Iterator[str]:
    """Yields each YAML file in the scope that names Knative, as a sorted target-relative path."""
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in exclusions.DEFAULT_EXCLUDE_DIRS and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            if not name.lower().endswith(_YAML_SUFFIXES):
                continue
            relative = (relative_dir / name).as_posix()
            path = Path(directory) / name
            if scope.excludes(relative) or not path.is_file() or path.is_symlink():
                continue
            try:
                if path.stat().st_size <= _MAX_FILE_BYTES and _MARKER.encode() in path.read_bytes():
                    yield relative
            except OSError:
                continue


def _documents(path: Path) -> list[yaml.Node] | None:
    """Returns the node tree of each YAML document in a file, or None when it does not parse."""
    try:
        text = path.read_text(encoding="utf-8")
        return [node for node in yaml.compose_all(text, Loader=yaml.SafeLoader) if node is not None]
    except (OSError, UnicodeDecodeError, yaml.YAMLError, RecursionError):
        # A deeply nested document can exhaust the recursion of the composer.
        return None


def _get(node: yaml.Node | None, key: str) -> yaml.Node | None:
    """Returns the value node of a key in a mapping node, or None. The last entry of a key wins, as in PyYAML."""
    if not isinstance(node, yaml.MappingNode):
        return None
    found = None
    for key_node, value_node in node.value:
        if isinstance(key_node, yaml.ScalarNode) and key_node.value == key:
            found = value_node
    return found


def _path(node: yaml.Node | None, *keys: str) -> yaml.Node | None:
    """Returns the node at a path of keys, or None."""
    for key in keys:
        node = _get(node, key)
    return node


def _text(node: yaml.Node | None) -> str:
    """Returns the text of a scalar node, or "" for any other node."""
    return node.value if isinstance(node, yaml.ScalarNode) else ""


def _integer(node: yaml.Node | None) -> int | None:
    """Returns the integer of a scalar node, quoted or not, or None."""
    text = _text(node).strip()
    return int(text) if text.isdigit() else None


def _line(node: yaml.Node | None) -> int | None:
    """Returns the one-based line where a node starts."""
    return node.start_mark.line + 1 if node is not None else None
