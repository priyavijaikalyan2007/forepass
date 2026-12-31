# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6657d9a6-d8db-4f1c-89ed-e28bdb61eb1c
# Created: 2026

# COMPONENT: ForePassCorpusTrufflehogRecipes
# PURPOSE: Writes a planted secret and a near miss for each TruffleHog detector that checks a value in ways that its
#          patterns do not show, such as a checksum, a decoded part, or a length (#300).
# RELATES: [[ForePassCorpusTrufflehog]]
# FLOW: corpus_trufflehog.draw -> RECIPES[package](rng) -> the planted line and the near miss
# SECURITY: Each value comes from the seeded generator, and no service issued it. No host name resolves.

"""Recipes for the TruffleHog detectors whose patterns do not show each check.

A pattern shows the form of a secret, but a detector can also check its
value: a checksum, a part that must decode to a known form, a length, or a
user name that must not be `anonymous`. A draw from the pattern alone rarely
passes such a check. So each recipe here writes a value in the provider's
form, and a near miss that fails one check, such as a wrong checksum.

Each recipe states the form in its own words. The pinned binary still
decides, as for each other draw.
"""

from __future__ import annotations

import base64
import json
import random
import string
import zlib
from collections.abc import Callable

_ALNUM = string.ascii_letters + string.digits
_LOWER = string.ascii_lowercase + string.digits
_BASE62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
_BASE64 = _ALNUM + "+/"

# A recipe returns the planted line and the near miss.
Recipe = Callable[[random.Random], tuple[str, str]]


def _text(rng: random.Random, length: int, alphabet: str = _ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def _name(rng: random.Random) -> str:
    """Returns a short lower-case name, such as a user or a host label."""
    return rng.choice(string.ascii_lowercase) + _text(rng, 7, _LOWER)


def _email(rng: random.Random) -> str:
    return f"{_name(rng)}@{_name(rng)}.net"


def _uuid(rng: random.Random, alphabet: str = "0123456789abcdef") -> str:
    return "-".join(_text(rng, size, alphabet) for size in (8, 4, 4, 4, 12))


def _alnum_base64(build: Callable[[], bytes]) -> str:
    """Returns the base64 form of the first bytes from `build` whose form holds letters and digits alone."""
    while True:
        encoded = base64.b64encode(build()).decode("ascii")
        if encoded.isalnum():
            return encoded


def aws_session_keys(rng: random.Random) -> tuple[str, str]:
    """A key ID that starts with ASIA, a secret of 40 characters, and a session token that holds YXdz.

    The near miss drops YXdz from the session token, which a token of AWS always holds.
    """
    key_id = "ASIA" + _text(rng, 16, string.ascii_uppercase + string.digits)
    secret = _text(rng, 40, _BASE64)
    session = _text(rng, 60, _ALNUM) + "YXdz" + _text(rng, 60, _ALNUM)
    return f"{key_id} {secret} {session}", f"{key_id} {secret} {session.replace('YXdz', 'QmFy')}"


def azuresastoken(rng: random.Random) -> tuple[str, str]:
    """A blob URL with a shared access signature: the permissions, the dates, the version, the resource, and sig.

    The near miss has no signature.
    """
    url = f"https://{_name(rng)}.blob.core.windows.net/{_name(rng)}"
    signature = _text(rng, 43, _ALNUM) + "%3D"
    query = "sp=r&st=2026-01-01T00:00:00Z&se=2027-01-01T00:00:00Z&spr=https&sv=2022-11-02&sr=c"
    return f"{url}?{query}&sig={signature}", f"{url}?{query}"


def bitbucketapppassword(rng: random.Random) -> tuple[str, str]:
    """A user and an app password that starts with ATBB, joined by a colon. The near miss starts with ATB alone."""
    user, secret = _name(rng), _text(rng, 32)
    return f"bitbucket {user}:ATBB{secret}", f"bitbucket {user}:ATB{secret}"


def atlassian_data_center(keyword: str) -> Recipe:
    """A personal access token of an Atlassian Data Center product: base64 of a numeric ID, a colon, and random bytes.

    Its first character is M, N, or O, since the ID starts with a digit. The near miss's ID holds letters.
    """

    def recipe(rng: random.Random) -> tuple[str, str]:
        tail = bytes(rng.randrange(256) for _ in range(20))
        token = base64.b64encode(_text(rng, 12, string.digits).encode() + b":" + tail).decode("ascii")
        other = base64.b64encode(_text(rng, 12, string.ascii_lowercase).encode() + b":" + tail).decode("ascii")
        return f"{keyword} token = {token} ", f"{keyword} token = {other} "

    return recipe


def endorlabs(rng: random.Random) -> tuple[str, str]:
    """A key and a secret, each endr+ and 16 characters. The near miss gives each 8."""
    key, secret = _text(rng, 16), _text(rng, 16)
    return f"endr+{key} endr+{secret}", f"endr+{key[:8]} endr+{secret[:8]}"


def intercom(rng: random.Random) -> tuple[str, str]:
    """An access token: base64 of tok: and 40 characters. The near miss decodes to tak: instead."""
    body = _text(rng, 40).encode()
    token = base64.b64encode(b"tok:" + body).decode("ascii")
    other = base64.b64encode(b"tak:" + body).decode("ascii")
    return f"intercom_token = {token}", f"intercom_token = {other}"


def larksuite(rng: random.Random) -> tuple[str, str]:
    """A tenant access token: t- and 30 characters. The near miss has 10, below the least of 14."""
    token = _text(rng, 30)
    return f"lark tenant_access_token = t-{token} ", f"lark tenant_access_token = t-{token[:10]} "


def alegra(rng: random.Random) -> tuple[str, str]:
    """A user's email and a token of 20 characters, each after the provider's name. The near miss's token has 10."""
    email, token = _email(rng), _text(rng, 20, _LOWER)
    return f"alegra user {email} alegra token {token}", f"alegra user {email} alegra token {token[:10]}"


def clickhelp(rng: random.Random) -> tuple[str, str]:
    """A portal on clickhelp.co, a user's email, and an API key of 24 characters. The near miss's key has 12."""
    portal, email, key = f"{_name(rng)}.clickhelp.co", _email(rng), _text(rng, 24)
    return f"clickhelp {portal} {email} api key {key}", f"clickhelp {portal} {email} api key {key[:12]}"


def auth0managementapitoken(rng: random.Random) -> tuple[str, str]:
    """A tenant domain and a management API token of 2,100 characters. The near miss's token has 1,000.

    The detector reports a token of 2,000 to 5,000 characters only.
    """
    domain = f"{_name(rng)}.us.auth0.com"
    token = "ey" + _text(rng, 2100)
    return f"{domain} {token}", f"{domain} {token[:1000]}"


def mongodb(rng: random.Random) -> tuple[str, str]:
    """A connection string with a password. The near miss's password is a run of x, which reads as a placeholder."""
    user, password, host = _name(rng), _text(rng, 16), f"{_name(rng)}.mongo.internal"
    return (f"mongodb://{user}:{password}@{host}:27017/admin",
            f"mongodb://{user}:{'x' * 16}@{host}:27017/admin")


def postgres(rng: random.Random) -> tuple[str, str]:
    """A connection string with a password and a host. The near miss's host is localhost, which the detector skips."""
    user, password = _name(rng), _text(rng, 16)
    return (f"postgresql://{user}:{password}@{_name(rng)}.db.internal:5432/app",
            f"postgresql://{user}:{password}@localhost:5432/app")


def rabbitmq(rng: random.Random) -> tuple[str, str]:
    """An AMQP URL with a password. The near miss's password is a variable, which starts with $."""
    user, password, host = _name(rng), _text(rng, 16), f"{_name(rng)}.mq.internal"
    return f"amqp://{user}:{password}@{host}:5672/app", f"amqp://{user}:$MQ_PASSWORD@{host}:5672/app"


def uri(rng: random.Random) -> tuple[str, str]:
    """A web address with a user and a password. The near miss's password is asterisks, which read as a placeholder."""
    user, password, host = _name(rng), _text(rng, 16), f"{_name(rng)}.example.net"
    return f"https://{user}:{password}@{host}/{_name(rng)}", f"https://{user}:{'*' * 16}@{host}/{_name(rng)}"


def ftp(rng: random.Random) -> tuple[str, str]:
    """An FTP URL with a user and a password. The near miss's user is anonymous, which the detector skips."""
    user, password, host = _name(rng), _text(rng, 16), f"{_name(rng)}.files.internal"
    return f"ftp://{user}:{password}@{host}/upload", f"ftp://anonymous:{password}@{host}/upload"


def ngc(rng: random.Random) -> tuple[str, str]:
    """An API key: base64 of 26 characters, a colon, and an ID in the form of a UUID, 84 letters and digits.

    The near miss decodes to a dot in place of the colon.
    """
    head = _text(rng, 26)
    key = _alnum_base64(lambda: (head + ":" + _uuid(rng, _ALNUM)).encode())
    other = _alnum_base64(lambda: (head + "." + _uuid(rng, _ALNUM)).encode())
    return f"ngc_api_key = {key}", f"ngc_api_key = {other}"


def serval(rng: random.Random) -> tuple[str, str]:
    """A secret: svl_secret_, a tag, 43 characters, and a checksum of 6.

    The checksum is the CRC-32 of the tag, an underscore, and the 43 characters, written in base 62. The near miss
    has a wrong checksum.
    """
    tag, body = "pk", _text(rng, 43, _BASE62)
    checksum = _base62(zlib.crc32(f"{tag}_{body}".encode()), 6)
    wrong = checksum[1:] + checksum[0] if checksum[1:] + checksum[0] != checksum else _base62(0, 6)
    return f"svl_secret_{tag}_{body}{checksum}", f"svl_secret_{tag}_{body}{wrong}"


def _base62(number: int, width: int) -> str:
    out = []
    for _ in range(width):
        out.append(_BASE62[number % 62])
        number //= 62
    return "".join(reversed(out))


def reallysimplesystems(rng: random.Random) -> tuple[str, str]:
    """A token of two parts that each start with ey: 155 characters, a dot, and 918.

    The near miss's second part has 100.

    TruffleHog gives a detector the 512 bytes on each side of each keyword, and joins the spans that overlap. This
    token is longer than one span, so the keyword comes before the token and twice inside its second part.
    """
    keyword = "reallysimplesystems"
    first = "ey" + _text(rng, 153)
    second = "ey" + _text(rng, 300) + keyword + _text(rng, 300) + keyword + _text(rng, 316 - 2 * len(keyword))
    return f"{keyword} {first}.{second}", f"{keyword} {first}.{second[:100]}"


def _base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def jwt(rng: random.Random) -> tuple[str, str]:
    """A JSON Web Token signed with RS256. The near miss names HS256, which the detector skips.

    A token signed with a shared secret cannot be checked against a public key, so the detector drops each HMAC
    algorithm.
    """
    claims = _base64url(json.dumps({"sub": _name(rng), "iat": 1767225600}).encode())
    while True:
        signature = _base64url(bytes(rng.randrange(256) for _ in range(64)))
        if signature[-1].isalnum():
            break

    def token(algorithm: str) -> str:
        return f"{_base64url(json.dumps({'alg': algorithm, 'typ': 'JWT'}).encode())}.{claims}.{signature}"

    return token("RS256"), token("HS256")


def docker(rng: random.Random) -> tuple[str, str]:
    """A Docker configuration with a registry and the base64 of a user and a password.

    The near miss names registry.example.com:5000, one of the example registries that the detector skips.
    """
    auth = base64.b64encode(f"{_name(rng)}:{_text(rng, 20)}".encode()).decode("ascii")

    def config(registry: str) -> str:
        return json.dumps({"auths": {registry: {"auth": auth}}})

    return config(f"registry.{_name(rng)}.example"), config("registry.example.com:5000")


def gcp(rng: random.Random) -> tuple[str, str]:
    """The key file of a service account, on one line. The near miss has a comma missing, so it is not JSON."""
    project = _name(rng)
    key = json.dumps({
        "type": "service_account", "project_id": project, "private_key_id": _text(rng, 40, "0123456789abcdef"),
        "client_email": f"{_name(rng)}@{project}.iam.gserviceaccount.com", "client_id": _text(rng, 21, string.digits),
        "auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": "https://oauth2.googleapis.com/token",
        "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
    })
    return key, key.replace('", "project_id"', '" "project_id"')


def gcpapplicationdefaultcredentials(rng: random.Random) -> tuple[str, str]:
    """The credentials that gcloud writes for a user, on one line. The near miss has a comma missing."""
    client = f"{_text(rng, 12, string.digits)}-{_text(rng, 32, _LOWER)}.apps.googleusercontent.com"
    key = json.dumps({
        "client_id": client, "client_secret": _text(rng, 24), "refresh_token": "1//" + _text(rng, 60),
        "type": "authorized_user",
    })
    return key, key.replace('", "client_secret"', '" "client_secret"')


def sqlserver(rng: random.Random) -> tuple[str, str]:
    """A connection string of SQL Server with a password. The near miss has no password."""
    head = f"Server={_name(rng)}.db.internal;Database={_name(rng)};User Id={_name(rng)};"
    return f"{head}Password={_text(rng, 16)};", f"{head}Encrypt=true;"


def snowflake(rng: random.Random) -> tuple[str, str]:
    """An account, a user, and a password with a lower-case letter, a capital, and a digit.

    The near miss's password is lower-case alone, which the detector skips.
    """
    account = "".join(rng.choice(string.ascii_lowercase) for _ in range(7)) + "-" + _name(rng)
    user, password = _name(rng), "Ab3" + _text(rng, 13)
    line = "snowflake account = {} user = {} password = {}"
    return line.format(account, user, password), line.format(account, user, password.lower().replace("3", "x"))


def couchbase(rng: random.Random) -> tuple[str, str]:
    """A Capella host, a user, and a password with a lower-case letter, a capital, a digit, and a symbol.

    The near miss's password has no symbol, which the detector skips.
    """
    host, user, password = f"couchbases://cb.{_name(rng)}.cloud.couchbase.com", _name(rng), "Ab3!" + _text(rng, 12)
    line = "{} user = {} password = {}"
    return line.format(host, user, password), line.format(host, user, password.replace("!", "x"))


def _ec_key(rng: random.Random) -> str:
    """Returns the PEM of a P-256 private key in SEC1 form.

    Each line break of the PEM is written as a backslash and the letter n.

    The key has its version, its 32 private bytes, and the curve's name, and no public key, which is optional.
    """
    secret = bytes([rng.randrange(1, 128)]) + bytes(rng.randrange(256) for _ in range(31))
    curve = bytes.fromhex("a00a06082a8648ce3d030107")
    der = b"\x30\x31\x02\x01\x01\x04\x20" + secret + curve
    body = base64.b64encode(der).decode("ascii")
    return f"-----BEGIN EC PRIVATE KEY-----\\n{body}\\n-----END EC PRIVATE KEY-----\\n"


def privatekey(rng: random.Random) -> tuple[str, str]:
    """An EC private key that parses. The near miss's body is random bytes, which do not parse as a key."""
    key = _ec_key(rng)
    body = key.split("\\n")[1]
    return key, key.replace(body, base64.b64encode(bytes(rng.randrange(256) for _ in range(51))).decode("ascii"))


def coinbase(rng: random.Random) -> tuple[str, str]:
    """The name of an API key and its EC private key. The near miss's key body does not parse."""
    name = f"organizations/{_uuid(rng)}/apiKeys/{_uuid(rng)}"
    key, other = privatekey(rng)
    return f"{name} {key}", f"{name} {other}"


# The recipe of each detector, by its package in TruffleHog's source.
RECIPES: dict[str, Recipe] = {
    "pkg/detectors/alegra": alegra,
    "pkg/detectors/atlassiandatacenter/confluencedatacenter": atlassian_data_center("confluence"),
    "pkg/detectors/atlassiandatacenter/jiradatacenterpat": atlassian_data_center("jira"),
    "pkg/detectors/auth0managementapitoken": auth0managementapitoken,
    "pkg/detectors/aws/session_keys": aws_session_keys,
    "pkg/detectors/azuresastoken": azuresastoken,
    "pkg/detectors/bitbucketapppassword": bitbucketapppassword,
    "pkg/detectors/clickhelp": clickhelp,
    "pkg/detectors/coinbase": coinbase,
    "pkg/detectors/couchbase": couchbase,
    "pkg/detectors/docker": docker,
    "pkg/detectors/endorlabs": endorlabs,
    "pkg/detectors/ftp": ftp,
    "pkg/detectors/gcp": gcp,
    "pkg/detectors/gcpapplicationdefaultcredentials": gcpapplicationdefaultcredentials,
    "pkg/detectors/intercom": intercom,
    "pkg/detectors/jwt": jwt,
    "pkg/detectors/larksuite": larksuite,
    "pkg/detectors/mongodb": mongodb,
    "pkg/detectors/ngc": ngc,
    "pkg/detectors/postgres": postgres,
    "pkg/detectors/privatekey": privatekey,
    "pkg/detectors/rabbitmq": rabbitmq,
    "pkg/detectors/reallysimplesystems": reallysimplesystems,
    "pkg/detectors/serval": serval,
    "pkg/detectors/snowflake": snowflake,
    "pkg/detectors/sqlserver": sqlserver,
    "pkg/detectors/uri": uri,
}
