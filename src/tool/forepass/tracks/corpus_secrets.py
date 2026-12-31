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
        "value", _jwt, lambda rng: f"eyJub3QganNvbg.eyJub3Q.{_draw(rng, _URLSAFE, 20)}"), also=("gitleaks:secret.jwt",)),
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
        "password", lambda rng: _draw(rng, _ALNUM, 16), lambda rng: "${DATABASE_PASSWORD}")),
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

# The comment and the assignment of each language folder.
_SYNTAX = {
    "python": ("#", '{name} = "{value}"'),
    "typescript": ("//", 'export const {name} = "{value}";'),
    "csharp": ("//", 'public static class Case {{ public const string {name} = "{value}"; }}'),
}


def secret_files(language: str, case_set: str) -> dict[str, str]:
    """Returns the secret case files of a language folder, by their path in the copy.

    Args:
        language: The language folder, such as python.
        case_set: "full" or "common". A file of an uncommon provider is marked to run only in the full set.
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
    del case_set  # The marker in each file decides, so the common set drops the file after it is written.
    return files
