# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: fc81bc7d-c42c-4bc9-a815-fed83d321f7a
# Created: 2026

# COMPONENT: ForePassCorpusBanditB1xxBasics
# PURPOSE: The cases of Bandit's tests B101 to B202, such as asserts, exec, passwords, and requests (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

import os
import tarfile
import tempfile

import flask
import requests


def check_positive(value):
    # ruleid: bandit:bandit.B101
    assert value > 0
    # ok: bandit:bandit.B101
    return check_value(value)


def check_value(value):
    if value <= 0:
        raise ValueError("The value must be positive.")
    return value


def run_code(code):
    # ruleid: bandit:bandit.B102
    exec(code)
    # ok: bandit:bandit.B102
    return compile(code, "<string>", "exec")


def open_up(path):
    # ruleid: bandit:bandit.B103
    os.chmod(path, 0o777)
    # ok: bandit:bandit.B103
    os.chmod(path, 0o600)


def listen_address():
    # ruleid: bandit:bandit.B104
    everyone = "0.0.0.0"
    # ok: bandit:bandit.B104
    local = "127.0.0.1"
    return everyone, local


def database_settings():
    # ruleid: bandit:bandit.B105, detect-secrets:secret.secret-keyword
    password = "correct-horse-battery"
    # ok: bandit:bandit.B105
    token = os.environ["DATABASE_TOKEN"]
    return password, token


def connect(client, secret):
    # ruleid: bandit:bandit.B106
    client.login(user="admin", password="correct-horse-battery")
    # ok: bandit:bandit.B106
    client.login(user="admin", password=secret)


# ruleid: bandit:bandit.B107
def login(user, password="correct-horse-battery"):
    return user, password


# ok: bandit:bandit.B107
def login_with(user, password=None):
    return user, password


def write_report(text):
    # ruleid: bandit:bandit.B108
    with open("/tmp/report.txt", "w", encoding="utf-8") as handle:
        handle.write(text)
    # ok: bandit:bandit.B108
    handle, path = tempfile.mkstemp()
    os.close(handle)
    return path


def read_optional(path):
    try:
        return open(path, encoding="utf-8").read()
    # ruleid: bandit:bandit.B110
    except Exception:
        pass
    try:
        return open(path, encoding="utf-8").read()
    # ok: bandit:bandit.B110
    except OSError:
        return ""


def read_each(paths):
    texts = []
    for path in paths:
        try:
            texts.append(open(path, encoding="utf-8").read())
        # ruleid: bandit:bandit.B112
        except Exception:
            continue
    for path in paths:
        try:
            texts.append(open(path, encoding="utf-8").read())
        # ok: bandit:bandit.B112
        except OSError:
            texts.append("")
    return texts


def fetch(url):
    # ruleid: bandit:bandit.B113
    slow = requests.get(url)
    # ok: bandit:bandit.B113
    quick = requests.get(url, timeout=10)
    return slow, quick


def serve(app: flask.Flask):
    # ruleid: bandit:bandit.B201
    app.run(debug=True)
    # ok: bandit:bandit.B201
    app.run(debug=False)


def unpack(path, folder):
    with tarfile.open(path) as archive:
        # ruleid: bandit:bandit.B202
        archive.extractall(folder)
    with tarfile.open(path) as archive:
        # ok: bandit:bandit.B202
        archive.extractall(folder, filter="data")
