# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 73ea66ef-4ef4-4132-b135-86ee3fbac3e2
# Created: 2026

# COMPONENT: ForePassCorpusTrufflehogRecipesTests
# PURPOSE: Tests of the recipes that write a planted secret and a near miss for TruffleHog's detectors with checks
#          that their patterns do not show (#300).
# RELATES: [[ForePassCorpusTrufflehogRecipes]] [[ForePassCorpusTrufflehog]]
# FLOW: pytest -> each recipe with fixed seeds -> the form of its lines
# SECURITY: Reads the committed table. No container starts, and no value is a real secret.

"""Tests of the recipes for TruffleHog's detectors."""

from __future__ import annotations

import base64
import json
import random
import re
import tomllib
import zlib
from pathlib import Path

import pytest

from forepass.tracks import corpus_regex, corpus_trufflehog, corpus_trufflehog_recipes

_TABLE = Path(__file__).resolve().parents[3] / "corpus" / corpus_trufflehog.TABLE_NAME
_SEEDS = range(12)
_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _detectors() -> dict[str, dict]:
    with _TABLE.open("rb") as handle:
        return {detector["package"]: detector for detector in tomllib.load(handle)["detector"]}


def _lines(package: str, seed: int = 0) -> tuple[str, str]:
    return corpus_trufflehog_recipes.RECIPES[f"pkg/detectors/{package}"](random.Random(seed))


def _b64(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4))


@pytest.mark.parametrize("package", sorted(corpus_trufflehog_recipes.RECIPES))
def test_each_recipe_draws_one_line_that_a_pattern_of_its_detector_matches(package: str) -> None:
    detector = _detectors()[package]
    for seed in _SEEDS:
        planted, near = corpus_trufflehog_recipes.RECIPES[package](random.Random(seed))
        assert planted != near and "\n" not in planted and "\n" not in near
        assert any(word.lower() in planted.lower() for word in detector["keywords"])
        assert any(re.search(corpus_regex.to_python(pattern), planted) for pattern in detector["patterns"].values())
    assert corpus_trufflehog_recipes.RECIPES[package](random.Random(3)) == \
        corpus_trufflehog_recipes.RECIPES[package](random.Random(3))


def test_a_draw_takes_the_lines_of_a_recipe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(corpus_trufflehog_recipes.RECIPES, "pkg/detectors/demo", lambda rng: ("planted", "near"))
    detector = {"name": "Demo", "package": "pkg/detectors/demo", "keywords": ["demo"], "patterns": {"p": "x{3}"}}
    assert corpus_trufflehog.draw(detector, 0) == corpus_trufflehog.Draw("planted", "near")


def test_the_serval_checksum_is_the_crc32_of_the_tag_and_the_body_in_base_62() -> None:
    def checksum_holds(line: str) -> bool:
        tag, body, checksum = line[len("svl_secret_"):][:2], line[-49:-6], line[-6:]
        number = 0
        for char in checksum:
            number = number * 62 + _BASE62.index(char)
        return number == zlib.crc32(f"{tag}_{body}".encode())

    for seed in _SEEDS:
        planted, near = _lines("serval", seed)
        assert checksum_holds(planted) and not checksum_holds(near)


def test_an_ngc_key_is_base64_of_a_name_a_colon_and_an_id() -> None:
    part = "[A-Za-z0-9]"
    form = re.compile(rf"{part}{{26}}([:.]){part}{{8}}-{part}{{4}}-{part}{{4}}-{part}{{4}}-{part}{{12}}")
    for seed in _SEEDS:
        planted, near = (line.split(" = ")[1] for line in _lines("ngc", seed))
        assert len(planted) == 84 and planted.isalnum()
        assert form.fullmatch(_b64(planted).decode())[1] == ":" and form.fullmatch(_b64(near).decode())[1] == "."


def test_an_intercom_token_decodes_to_tok() -> None:
    planted, near = (line.split(" = ")[1] for line in _lines("intercom"))
    assert len(planted) == 60 and planted.endswith("=")
    assert _b64(planted).startswith(b"tok:") and not _b64(near).startswith(b"tok:")


@pytest.mark.parametrize("package", ["atlassiandatacenter/confluencedatacenter",
                                     "atlassiandatacenter/jiradatacenterpat"])
def test_an_atlassian_token_decodes_to_a_numeric_id_and_a_colon(package: str) -> None:
    for seed in _SEEDS:
        planted, near = (line.split(" = ")[1].strip() for line in _lines(package, seed))
        assert planted[0] in "MNO" and len(planted) == 44
        assert _b64(planted).split(b":")[0].isdigit() and not _b64(near).split(b":")[0].isdigit()


def test_a_jwt_is_signed_with_rs256_and_its_near_miss_with_hs256() -> None:
    def algorithm(token: str) -> str:
        return json.loads(_b64(token.split(".")[0].replace("-", "+").replace("_", "/")))["alg"]

    for seed in _SEEDS:
        planted, near = _lines("jwt", seed)
        assert (algorithm(planted), algorithm(near)) == ("RS256", "HS256") and planted[-1].isalnum()


def test_a_docker_near_miss_names_an_example_registry() -> None:
    planted, near = (json.loads(line)["auths"] for line in _lines("docker"))
    assert list(near) == ["registry.example.com:5000"] and list(planted) != list(near)
    user, password = base64.b64decode(next(iter(planted.values()))["auth"]).decode().split(":")
    assert user and password


@pytest.mark.parametrize("package", ["privatekey", "coinbase"])
def test_a_private_key_is_sec1_der_of_a_p256_key(package: str) -> None:
    for seed in _SEEDS:
        planted, near = (line.split("\\n")[1] for line in _lines(package, seed))
        der = base64.b64decode(planted)
        # SEQUENCE, INTEGER 1, OCTET STRING of 32 bytes, then the curve's name.
        assert der[:7] == bytes.fromhex("30310201010420") and len(der) == 51
        assert der[-12:] == bytes.fromhex("a00a06082a8648ce3d030107")
        # A first byte below 0x80 keeps the key below the order of the curve, and the key is not zero.
        assert 0 < der[7] < 0x80
        assert base64.b64decode(near)[:7] != der[:7] or base64.b64decode(near)[-12:] != der[-12:]


def test_a_reallysimplesystems_token_lies_within_512_bytes_of_a_keyword() -> None:
    planted, near = _lines("reallysimplesystems")
    token = re.search(r"\bey\S{153}\.ey\S{916,1000}\b", planted)
    assert token and not re.search(r"\bey\S{153}\.ey\S{916,1000}\b", near)
    keywords = [match.start() for match in re.finditer("reallysimplesystems", planted.lower())]
    assert all(any(abs(index - keyword) < 512 for keyword in keywords) for index in range(*token.span()))


def test_a_gcp_key_is_json_and_its_near_miss_is_not() -> None:
    for package in ("gcp", "gcpapplicationdefaultcredentials"):
        planted, near = _lines(package)
        json.loads(planted)
        with pytest.raises(json.JSONDecodeError):
            json.loads(near)


@pytest.mark.parametrize(("package", "planted_holds", "near_holds"), [
    ("aws/session_keys", "YXdz", "QmFy"),
    ("mongodb", "@", ":" + "x" * 16 + "@"),
    ("postgres", ".db.internal", "@localhost"),
    ("rabbitmq", "amqp://", ":$MQ_PASSWORD@"),
    ("ftp", "ftp://", "ftp://anonymous:"),
    ("uri", "https://", ":" + "*" * 16 + "@"),
    ("sqlserver", "Password=", "Encrypt=true;"),
    ("couchbase", "!", "password = Ab3x"),
])
def test_a_near_miss_fails_the_check_that_its_detector_makes(package: str, planted_holds: str, near_holds: str) -> None:
    planted, near = _lines(package)
    assert planted_holds in planted and near_holds in near and near_holds not in planted


def test_a_bitbucket_near_miss_lacks_the_prefix_of_an_app_password() -> None:
    planted, near = _lines("bitbucketapppassword")
    assert ":ATBB" in planted and "ATBB" not in near


def test_the_lengths_that_a_detector_checks() -> None:
    planted, near = (line.split()[1] for line in _lines("auth0managementapitoken"))
    assert 2000 <= len(planted) <= 5000 and len(near) < 2000
    planted, near = (line.split(" = ")[1].strip() for line in _lines("larksuite"))
    assert len(planted) - 2 >= 14 > len(near) - 2
    planted, near = (line.split()[-1] for line in _lines("alegra"))
    assert len(planted) == 20 and len(near) < 20
    planted, near = (line.split()[-1] for line in _lines("clickhelp"))
    assert len(planted) == 24 and len(near) < 24
    planted, near = _lines("endorlabs")
    assert re.fullmatch(r"endr\+\w{16} endr\+\w{16}", planted) and not re.search(r"endr\+\w{16}", near)


def test_a_snowflake_password_has_each_kind_of_character_and_its_near_miss_lacks_a_capital() -> None:
    planted, near = (line.rsplit(" = ", 1)[1] for line in _lines("snowflake"))
    assert any(c.islower() for c in planted) and any(c.isupper() for c in planted)
    assert any(c.isdigit() for c in planted) and not any(c.isupper() for c in near)


def test_an_azure_sas_url_has_a_signature_and_its_near_miss_has_none() -> None:
    planted, near = _lines("azuresastoken")
    assert "&sig=" in planted and "sig=" not in near
    assert all(f"{key}=" in planted for key in ("sp", "sv", "sr", "se"))
