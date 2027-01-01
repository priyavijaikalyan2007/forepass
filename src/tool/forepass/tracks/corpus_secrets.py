# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: f5849a1d-63c4-468d-bec1-f014acc1ada4
# Created: 2026

# COMPONENT: ForePassCorpusSecrets
# PURPOSE: Builds a planted secret and a near miss for each detector of the secret scanners, when a corpus run starts
#          (#300).
# RELATES: [[ForePassCorpusGenerated]] [[ForePassFixtureCorpus]] [[ForePassDetectSecretsRunner]]
# FLOW: corpus_generated.write -> secret_files(language) -> one file per detector in the copy
# SECURITY: Each value is random, and no service issued it. No file of the repository holds one, so push protection
#           never sees one. A corpus run grants no network, so no scanner sends a value to a live service.

"""The secret cases of the fixture corpus.

Each recipe builds two values for one detector: a planted secret in the
detector's format, which the detector must report, and a near miss, which it
must not. Each value comes from a generator seeded by the rule's name, so a
run writes the same values each time, and a value never depends on chance.

The recipes follow the patterns of each detector in its pinned version. A
recipe that a detector stops reporting needs a new value, never an exemption.
"""

from __future__ import annotations

import base64
import json
import random
import string
from collections.abc import Callable
from dataclasses import dataclass

from forepass.core.errors import ForePassError
from forepass.tracks import corpus_gitleaks, corpus_trufflehog

_UPPER_DIGITS = string.ascii_uppercase + string.digits
_LOWER_DIGITS = string.ascii_lowercase + string.digits
_ALNUM = string.ascii_letters + string.digits
_HEX = "0123456789abcdef"
_BASE64 = _ALNUM + "+/"
_URLSAFE = _ALNUM + "-_"
_AZURE = "DefaultEndpointsProtocol=https;AccountName=examplestore;AccountKey="


@dataclass(frozen=True)
class Line:
    """One assignment of a case: a variable name, and the text of its string."""

    name: str
    value: str


@dataclass(frozen=True)
class Recipe:
    """The planted secret and the near miss of one detector.

    Attributes:
        tool: The scanner, such as detect-secrets.
        rule: The rule that ForePass reports, such as secret.github-token.
        build: Returns the defective line and the clean line, from a seeded generator.
        also: The rules of other tools that must report the planted secret too, such as the same provider's detector
            in another scanner. Each names its tool, such as gitleaks:secret.github-pat.
        common: Whether the case runs in the common set. A case of an uncommon provider runs only in the full set.
    """

    tool: str
    rule: str
    build: Callable[[random.Random], tuple[Line, Line]]
    also: tuple[str, ...] = ()
    common: bool = True


def _draw(rng: random.Random, alphabet: str, length: int) -> str:
    """Returns random characters of the alphabet. Each value holds a letter and a digit when the alphabet has both."""
    while True:
        text = "".join(rng.choice(alphabet) for _ in range(length))
        has_letter = any(char.isalpha() for char in text) or not any(char.isalpha() for char in alphabet)
        has_digit = any(char.isdigit() for char in text) or not any(char.isdigit() for char in alphabet)
        if has_letter and has_digit:
            return text


def _digits(rng: random.Random, length: int) -> str:
    return str(rng.randint(1, 9)) + "".join(rng.choice(string.digits) for _ in range(length - 1))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _repeat(rng: random.Random, alphabet: str, length: int) -> str:
    """Returns a value with little entropy: four random characters, repeated."""
    return (_draw(rng, alphabet, 4) * length)[:length]


def _jwt(rng: random.Random) -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps({"sub": f"corpus-{_draw(rng, _LOWER_DIGITS, 8)}", "iat": 1767139200}).encode())
    return f"{header}.{payload}.{_draw(rng, _URLSAFE, 43)}"


def _pair(name: str, defective: Callable[[random.Random], str], clean: Callable[[random.Random], str],
          clean_name: str | None = None) -> Callable[[random.Random], tuple[Line, Line]]:
    return lambda rng: (Line(name, defective(rng)), Line(clean_name or name, clean(rng)))


# The plugins of detect-secrets 1.5.0, by the slug of each plugin's secret_type. A variable name holds a keyword only
# where the plugin needs one. The public IP plugin has no recipe, since corpus/exemptions.toml shows that no value can
# pass the filters of detect-secrets.
DETECT_SECRETS = (
    Recipe("detect-secrets", "secret.aws-access-key", _pair(
        "value", lambda rng: "AKIA" + _draw(rng, _UPPER_DIGITS, 16),
        lambda rng: "AKIA" + _draw(rng, _UPPER_DIGITS, 15))),
    Recipe("detect-secrets", "secret.artifactory-credentials", _pair(
        "value", lambda rng: "AKC" + _draw(rng, _ALNUM, 40), lambda rng: "AKC" + _draw(rng, _ALNUM, 9))),
    Recipe("detect-secrets", "secret.azure-storage-account-access-key", _pair(
        "value",
        lambda rng: _AZURE + _draw(rng, _BASE64, 86) + "==", lambda rng: _AZURE + _draw(rng, _BASE64, 40)),
        also=("trufflehog:secret.azurestorage",)),
    Recipe("detect-secrets", "secret.base64-high-entropy-string", _pair(
        "value", lambda rng: _draw(rng, _BASE64, 48), lambda rng: _repeat(rng, _BASE64, 48))),
    Recipe("detect-secrets", "secret.basic-auth-credentials", _pair(
        "value", lambda rng: f"https://corpus:{_draw(rng, _ALNUM, 16)}@example.com/data",
        lambda rng: "https://corpus@example.com/data"), also=("trufflehog:secret.uri",)),
    Recipe("detect-secrets", "secret.cloudant-credentials", _pair(
        "cloudant_password", lambda rng: _draw(rng, _HEX, 64), lambda rng: _draw(rng, _HEX, 63))),
    Recipe("detect-secrets", "secret.discord-bot-token", _pair(
        "value",
        lambda rng: f"M{_draw(rng, _URLSAFE, 23)}.{_draw(rng, _URLSAFE, 6)}.{_draw(rng, _URLSAFE, 27)}",
        lambda rng: f"M{_draw(rng, _URLSAFE, 23)}.{_draw(rng, _URLSAFE, 6)}.{_draw(rng, _URLSAFE, 20)}")),
    Recipe("detect-secrets", "secret.github-token", _pair(
        "value", lambda rng: "ghp_" + _draw(rng, _ALNUM, 36), lambda rng: "ghp_" + _draw(rng, _ALNUM, 35)),
        also=("gitleaks:secret.github-pat", "trufflehog:secret.github")),
    Recipe("detect-secrets", "secret.gitlab-token", _pair(
        "value", lambda rng: "glpat-" + _draw(rng, _ALNUM, 20), lambda rng: "glpat-" + _draw(rng, _ALNUM, 19)),
        also=("gitleaks:secret.gitlab-pat", "trufflehog:secret.gitlab")),
    Recipe("detect-secrets", "secret.hex-high-entropy-string", _pair(
        "value", lambda rng: _draw(rng, _HEX, 40), lambda rng: _repeat(rng, _HEX, 40))),
    Recipe("detect-secrets", "secret.ibm-cos-hmac-credentials", _pair(
        "cos_secret_access_key", lambda rng: _draw(rng, _HEX, 48), lambda rng: _draw(rng, _HEX, 47))),
    Recipe("detect-secrets", "secret.ibm-cloud-iam-key", _pair(
        "ibm_cloud_iam_api_key", lambda rng: _draw(rng, _URLSAFE, 44), lambda rng: _draw(rng, _URLSAFE, 43))),
    Recipe("detect-secrets", "secret.json-web-token", _pair(
        "value", _jwt, lambda rng: f"eyJub3QganNvbg.eyJub3Q.{_draw(rng, _URLSAFE, 20)}"),
        also=("gitleaks:secret.jwt",)),
    Recipe("detect-secrets", "secret.mailchimp-access-key", _pair(
        "value", lambda rng: _draw(rng, _LOWER_DIGITS, 32) + "-us12",
        lambda rng: _draw(rng, _LOWER_DIGITS, 31) + "-us12")),
    Recipe("detect-secrets", "secret.npm-tokens", _pair(
        "value", lambda rng: "//registry.npmjs.org/:_authToken=npm_" + _draw(rng, _ALNUM, 36),
        lambda rng: "//registry.npmjs.org/:always-auth=true"),
        also=("gitleaks:secret.npm-access-token", "trufflehog:secret.npmtoken")),
    Recipe("detect-secrets", "secret.openai-token", _pair(
        "value", lambda rng: f"sk-{_draw(rng, _ALNUM, 20)}T3BlbkFJ{_draw(rng, _ALNUM, 20)}",
        lambda rng: "sk-" + _draw(rng, _ALNUM, 48)),
        also=("gitleaks:secret.openai-api-key", "trufflehog:secret.openai")),
    Recipe("detect-secrets", "secret.private-key", _pair(
        "value", lambda rng: "-----BEGIN OPENSSH PRIVATE KEY-----", lambda rng: "-----BEGIN PUBLIC KEY-----"),
        also=("gitleaks:secret.private-key",)),
    Recipe("detect-secrets", "secret.pypi-token", _pair(
        "value", lambda rng: "pypi-AgEIcHlwaS5vcmc" + _draw(rng, _URLSAFE, 80),
        lambda rng: "pypi-AgEIcHlwaS5vcmc" + _draw(rng, _URLSAFE, 40)), also=("gitleaks:secret.pypi-upload-token",)),
    Recipe("detect-secrets", "secret.secret-keyword", _pair(
        "password", lambda rng: _draw(rng, _ALNUM, 16), lambda rng: "$DATABASE_PASSWORD")),
    Recipe("detect-secrets", "secret.sendgrid-api-key", _pair(
        "value", lambda rng: f"SG.{_draw(rng, _URLSAFE, 22)}.{_draw(rng, _URLSAFE, 43)}",
        lambda rng: f"SG.{_draw(rng, _URLSAFE, 22)}.{_draw(rng, _URLSAFE, 30)}"),
        also=("gitleaks:secret.sendgrid-api-token", "trufflehog:secret.sendgrid")),
    Recipe("detect-secrets", "secret.slack-token", _pair(
        "value", lambda rng: f"xoxb-{_digits(rng, 12)}-{_digits(rng, 13)}-{_draw(rng, _LOWER_DIGITS, 24)}",
        lambda rng: "xoxb-corpus"), also=("gitleaks:secret.slack-bot-token", "trufflehog:secret.slack")),
    Recipe("detect-secrets", "secret.softlayer-credentials", _pair(
        "softlayer_api_key", lambda rng: _draw(rng, _LOWER_DIGITS, 64), lambda rng: _draw(rng, _LOWER_DIGITS, 63))),
    Recipe("detect-secrets", "secret.square-oauth-secret", _pair(
        "value", lambda rng: "sq0csp-" + _draw(rng, _URLSAFE, 43), lambda rng: "sq0csp-" + _draw(rng, _URLSAFE, 42))),
    Recipe("detect-secrets", "secret.stripe-access-key", _pair(
        "value", lambda rng: "sk_live_" + _draw(rng, _ALNUM, 24), lambda rng: "pk_live_" + _draw(rng, _ALNUM, 24)),
        also=("gitleaks:secret.stripe-access-token", "trufflehog:secret.stripe")),
    Recipe("detect-secrets", "secret.telegram-bot-token", _pair(
        "value", lambda rng: f"{_digits(rng, 9)}:{_draw(rng, _URLSAFE, 35)}",
        lambda rng: f"{_digits(rng, 9)}:{_draw(rng, _URLSAFE, 34)}"), also=("trufflehog:secret.telegrambottoken",)),
    Recipe("detect-secrets", "secret.twilio-api-key", _pair(
        "value", lambda rng: "SK" + _draw(rng, _LOWER_DIGITS, 32), lambda rng: "SK" + _draw(rng, _LOWER_DIGITS, 31))),
)

RECIPES = DETECT_SECRETS

# The providers whose cases run in the common set: the clouds, code hosts, package registries, and services that many
# projects use, and the generic rules. A rule of another provider runs only in the full set, to keep the common run
# short. A rule belongs to a provider when its id starts with the provider's name.
COMMON_PROVIDERS = (
    "adafruit", "age", "algolia", "alibaba", "anthropic", "artifactory", "asana", "atlassian", "auth0", "authress",
    "aws", "azure", "bitbucket", "cloudflare", "confluent", "curl", "databricks", "datadog", "digitalocean",
    "discord", "docker", "doppler", "dropbox", "facebook", "fastly", "firebase", "gcp", "generic", "github", "gitlab",
    "google", "grafana", "hashicorp", "heroku", "huggingface", "jfrog", "jwt", "kubernetes", "linear", "linkedin",
    "mailchimp", "mailgun", "microsoft", "new-relic", "newrelic", "notion", "npm", "nuget", "okta", "openai",
    "pkcs12", "postman", "private-key", "pulumi", "pypi", "sendgrid", "sentry", "shopify", "slack", "snyk",
    "sonar", "square", "stripe", "telegram", "twilio", "twitter", "vault", "vercel",
)


def is_common(rule_id: str, joined: bool = False) -> bool:
    """Returns whether a rule, such as github-pat, belongs to a common provider.

    Args:
        rule_id: The rule, without its `secret.` prefix.
        joined: Whether the rule joins its words with no separator, as TruffleHog's names do, such as githubapp. Then a
            provider of four letters or more also counts as a bare prefix. A shorter one, such as age, would also
            match an unrelated name, such as agendor.
    """
    return any(rule_id == name or rule_id.startswith(f"{name}-") or (joined and len(name) >= 4 and
                                                                     rule_id.startswith(name))
               for name in COMMON_PROVIDERS)

# The comment and the assignment of each language folder.
_SYNTAX = {
    "python": ("#", '{name} = "{value}"'),
    # Each declaration stands in a block of its own, so a file can declare a name twice.
    "typescript": ("//", '{{ const {name} = "{value}"; }}'),
    # As in TypeScript, and `_in_a_method` puts the blocks in a method. A long prefix would part a TruffleHog keyword
    # in the comment above from the value, since a pattern can ask for both within 40 characters.
    "csharp": ("//", '{{ const string {name} = "{value}"; }}'),
}


def secret_files(language: str, case_set: str, gitleaks: dict | None = None,
                 trufflehog: tuple[dict, corpus_trufflehog.Oracle] | None = None) -> dict[str, str]:
    """Returns the secret case files of a language folder, by their path in the copy.

    Args:
        language: The language folder, such as python.
        case_set: "full" or "common". A file of an uncommon provider is marked to run only in the full set.
        gitleaks: The default config of the pinned gitleaks, or None when its image could not give it.
        trufflehog: The table of TruffleHog's detectors and a scan of draws with its pinned image, or None.
    """
    comment, assignment = _SYNTAX.get(language, _SYNTAX["python"])
    suffix = {"python": ".py", "typescript": ".ts", "csharp": ".cs"}.get(language, ".py")
    files = {}
    for recipe in RECIPES:
        defective, clean = recipe.build(random.Random(f"{recipe.tool}:{recipe.rule}"))
        annotation = f"{recipe.tool}:{recipe.rule}"
        lines = [f"{comment} A planted secret for the fixture corpus. The value is random, and no service issued it.",
                 f"{comment} corpus-allow: generic-secrets"]
        if not recipe.common:
            lines.append(f"{comment} corpus-set: full")
        lines += [
            f"{comment} ruleid: {', '.join([annotation, *recipe.also])}",
            assignment.format(name=defective.name, value=defective.value),
            f"{comment} ok: {annotation}",
            assignment.format(name=clean.name, value=clean.value),
        ]
        slug = recipe.rule.removeprefix("secret.")
        files[f"secrets/{recipe.tool}/{slug.replace('-', '_')}{suffix}"] = "\n".join(lines) + "\n"
    files.update(_marker_files(comment, assignment, suffix))
    if gitleaks is not None:
        files.update(_gitleaks_files(gitleaks, comment, suffix))
    if trufflehog is not None:
        files.update(_trufflehog_files(*trufflehog, comment, suffix))
    del case_set  # The marker in each file decides, so the common set drops the file after it is written.
    if language == "csharp":
        files = {path: _in_a_method(text) if path.endswith(".cs") else text for path, text in files.items()}
    return files


def _in_a_method(text: str) -> str:
    """Puts the lines of a C# file in a method of a class that only the file sees, so each file can use one name.

    The first line stays first. It is a comment, and a TruffleHog case of the "first" layout plants its secret there.
    """
    first, _, rest = text.partition("\n")
    rest = "".join(f"{_unused_constant_case(line)}\n" for line in rest.splitlines())
    return (f"{first}\nnamespace Corpus;\n\nfile static class Secrets\n{{\n    public static void Declare()\n    {{\n"
            f"{rest}    }}\n}}\n")


def _unused_constant_case(line: str) -> str:
    """Marks a declaration as a case of the compiler's warning CS0219, a constant that nothing reads (#546).

    Each rule of the .NET image runs, and a declaration that only plants a secret reads nothing. Reading the
    constant would set off Roslynator's RCS1124 in its place, so the line names the warning that it gets.
    """
    if not line.startswith("{ const string "):
        return line
    # A value can hold "//", such as an address, so only the text after the block can be a comment.
    trailing = line[line.rindex("; }") + 3:]
    return f"{line} here-ruleid: dotnet:CS0219" if "//" in trailing else f"{line}  // here-ruleid: dotnet:CS0219"


# The marker of each secret scanner that hides a secret on its line, the scanner that reads it, and whether it stands
# on the line above.
_MARKERS = (
    ("trufflehog_ignore", "trufflehog:ignore", "trufflehog", False),
    ("gitleaks_allow", "gitleaks:allow", "gitleaks", False),
    ("allowlist_secret", "pragma: allowlist secret", "detect-secrets", False),
    ("allowlist_nextline", "pragma: allowlist nextline secret", "detect-secrets", True),
)


def _marker_files(comment: str, assignment: str, suffix: str) -> dict[str, str]:
    """Returns a file for each secret scanner's marker, on a secret that each scanner reports.

    ForePass reports the marker. By default, a tool honors its own marker, so only the marker's scanner drops the
    secret, and each other scanner still reports it.
    """
    recipe = next(item for item in DETECT_SECRETS if item.rule == "secret.github-token")
    scanners = [f"{recipe.tool}:{recipe.rule}", *recipe.also]
    files = {}
    for name, marker, owner, above in _MARKERS:
        planted, _clean = recipe.build(random.Random(f"marker:{name}"))
        line = assignment.format(name=planted.name, value=planted.value)
        hidden = ", ".join(item for item in scanners if item.startswith(f"{owner}:"))
        shown = ", ".join(item for item in scanners if not item.startswith(f"{owner}:"))
        lines = [f"{comment} A planted secret for the fixture corpus. The value is random, and no service issued it.",
                 f"{comment} corpus-allow: generic-secrets"]
        if above:
            lines += [f"{comment} ruleid: forepass:forepass.suppression-comment", f"{comment} {marker}",
                      f"{line}  {comment} here-ruleid: {shown} here-ok: {hidden}"]
        else:
            lines += [f"{comment} ruleid: forepass:forepass.suppression-comment, {shown}", f"{comment} ok: {hidden}",
                      f"{line}  {comment} {marker}"]
        files[f"secrets/markers/{name}{suffix}"] = "\n".join(lines) + "\n"
    return files


# The comment of each kind of file that a gitleaks rule asks for by its name: its opener, its closer, and a first line.
_COMMENTS = {
    ".php": ("//", "", "<?php"),
    ".hcl": ("#", "", ""),
    ".tf": ("#", "", ""),
    ".yaml": ("#", "", ""),
    ".yml": ("#", "", ""),
    ".config": ("<!--", " -->", '<?xml version="1.0" encoding="utf-8"?>'),
}


def render_case(tool: str, comment: str, rule: str, defective: str, clean: str, here: bool,
                name: str) -> tuple[str, int, int] | None:
    """Builds the file of a secret scanner's rule, with the comment of its kind of file.

    Returns:
        The text and the number of each case's line, or None when the text does not read as its two cases.
    """
    opener, closer, first = _COMMENTS.get("." + name.rsplit(".", 1)[-1], (comment, "", ""))
    annotation = f"{tool}:{rule}"
    lines = [first] if first else []
    lines += [f"{opener} A planted secret for the fixture corpus. The value is random, and no service issued it."
              f"{closer}", f"{opener} corpus-allow: generic-secrets{closer}"]
    if not is_common(rule.removeprefix("secret."), joined=tool == "trufflehog"):
        lines.append(f"{opener} corpus-set: full{closer}")
    if here:
        lines += [f"{opener} {defective} {comment} here-ruleid: {annotation}{closer}",
                  f"{opener} {clean} {comment} here-ok: {annotation}{closer}"]
    else:
        lines += [f"{opener} ruleid: {annotation}{closer}", f"{opener} {defective}{closer}",
                  f"{opener} ok: {annotation}{closer}", f"{opener} {clean}{closer}"]
    text = "\n".join(lines) + "\n"
    defective_line, clean_line = (len(lines) - 1, len(lines)) if here else (len(lines) - 2, len(lines))
    # A drawn line could read as an annotation by chance, so a file counts only when it names its two cases.
    try:
        named = [(item.line, item.rule, item.defective) for item in _read("case", text)]
    except ForePassError:
        return None  # The text ends after an annotation, so the draw read as one.
    if named != [(defective_line, rule, True), (clean_line, rule, False)]:
        return None
    return text, defective_line, clean_line


def _gitleaks_files(config: dict, comment: str, suffix: str) -> dict[str, str]:
    """Returns the files of each gitleaks rule. Each case is a comment, since its text can hold quotes."""

    def render(rule: str, defective: str, clean: str, here: bool, name: str) -> tuple[str, int, int] | None:
        return render_case("gitleaks", comment, rule, defective, clean, here, name)

    def render_names(rule: str, reported: str, other: str) -> dict[str, str]:
        header = "# A planted file for the fixture corpus. gitleaks reports a file with this name."
        marker = "" if is_common(rule.removeprefix("secret.")) else "# corpus-set: full\n"
        return {reported: f"{header}\n{marker}# file-ruleid: gitleaks:{rule}\n",
                other: f"{header}\n{marker}# file-ok: gitleaks:{rule}\n"}

    built, _failed = corpus_gitleaks.cases(config, f"generated/secrets/gitleaks/case{suffix}", render, render_names)
    files = {}
    for case in built:
        for name, text in case.files.items():
            if name.endswith(f"/case{suffix}"):
                name = name.replace(f"/case{suffix}", f"/{case.rule.removeprefix('secret.').replace('-', '_')}{suffix}")
            files[name.removeprefix("generated/")] = text
    return files


def render_first(tool: str, comment: str, rule: str, value: str, defective: bool) -> str | None:
    """Builds a file whose first line is one case, a planted secret or a near miss, with its annotation on that line.

    Returns:
        The text, or None when the text does not read as its one case.
    """
    annotation = f"{comment} here-{'ruleid' if defective else 'ok'}: {tool}:{rule}"
    lines = [f"{comment} {value} {annotation}",
             f"{comment} A planted secret for the fixture corpus. The value is random, and no service issued it.",
             f"{comment} corpus-allow: generic-secrets"]
    if not is_common(rule.removeprefix("secret."), joined=tool == "trufflehog"):
        lines.append(f"{comment} corpus-set: full")
    text = "\n".join(lines) + "\n"
    try:
        named = [(item.line, item.rule, item.defective) for item in _read("case", text)]
    except ForePassError:
        return None
    return text if named == [(1, rule, defective)] else None


def _trufflehog_files(table: dict, oracle: corpus_trufflehog.Oracle, comment: str, suffix: str) -> dict[str, str]:
    """Returns the files of each TruffleHog detector whose draw the pinned binary reports on its planted line alone."""
    files, _failed = corpus_trufflehog.calibrate(table["detector"], trufflehog_render(comment, suffix), oracle, suffix)
    return files


def trufflehog_render(comment: str, suffix: str) -> corpus_trufflehog.Render:
    """Returns the builder of a TruffleHog detector's case files, in each layout of `corpus_trufflehog.LAYOUTS`."""

    def render(rule: str, defective: str, clean: str, layout: str,
               name: str) -> dict[str, tuple[str, frozenset[int]]] | None:
        if layout == "first":
            # The near miss goes into a file of its own, which TruffleHog must not report at all.
            reported = render_first("trufflehog", comment, rule, defective, True)
            other = render_first("trufflehog", comment, rule, clean, False)
            if reported is None or other is None:
                return None
            return {name: (reported, frozenset({1})), name.removesuffix(suffix) + "_ok" + suffix: (other, frozenset())}
        built = render_case("trufflehog", comment, rule, defective, clean, layout == "here", name)
        if built is None:
            return None
        text, defective_line, _clean_line = built
        return {name: (text, frozenset({defective_line}))}

    return render


def _read(name: str, text: str) -> list:
    from forepass.tracks import corpus

    return corpus.read_cases_of_text(name, text)
