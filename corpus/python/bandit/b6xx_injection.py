# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 01284f6d-de7c-49b0-828b-0a43cc6a26c5
# Created: 2026

# COMPONENT: ForePassCorpusBanditB6xxInjection
# PURPOSE: The cases of Bandit's injection tests, B601 to B615 (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

import logging.config
import os
# ruleid: bandit:bandit.B404
import subprocess

import paramiko
import torch
from django.contrib.auth.models import User
from django.db.models.expressions import RawSQL
from transformers import AutoModel


def remote(client: paramiko.SSHClient, command):
    # ruleid: bandit:bandit.B601
    output = client.exec_command(command)
    # ok: bandit:bandit.B601
    files = client.open_sftp()
    return output, files


def helper(command, runner):
    # ruleid: bandit:bandit.B604
    runner.start(command, shell=True)
    # ok: bandit:bandit.B604
    runner.start(command, shell=False)


def system(command):
    # ruleid: bandit:bandit.B605
    os.system(command)
    # ok: bandit:bandit.B603, bandit:bandit.B605
    return os.path.join("logs", command)


def replace_process(path, arguments):
    # ruleid: bandit:bandit.B606
    os.execv(path, arguments)
    # ok: bandit:bandit.B606
    return os.getpid()


def list_files():
    # ruleid: bandit:bandit.B603, bandit:bandit.B607
    short = subprocess.call(["ls", "-l"])
    # ok: bandit:bandit.B607
    # ruleid: bandit:bandit.B603
    full = subprocess.call(["/bin/ls", "-l"])
    return short, full


def find_user(cursor, name):
    # ruleid: bandit:bandit.B608
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
    # ok: bandit:bandit.B608
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))


def archive_all():
    # ruleid: bandit:bandit.B605, bandit:bandit.B607, bandit:bandit.B609
    os.system("tar cf archive.tar *")
    # ok: bandit:bandit.B609
    # ruleid: bandit:bandit.B605, bandit:bandit.B607
    os.system("tar cf archive.tar data")


def filtered_users(condition):
    # ruleid: bandit:bandit.B610
    loose = User.objects.extra(where=[condition])
    # ok: bandit:bandit.B610
    strict = User.objects.filter(username=condition)
    return loose, strict


def annotated(text):
    # ruleid: bandit:bandit.B611
    raw = RawSQL(text, [])
    # ok: bandit:bandit.B611
    plain = User.objects.filter(username=text)
    return raw, plain


def listen():
    # ruleid: bandit:bandit.B612
    unchecked = logging.config.listen(9999)
    # ok: bandit:bandit.B612
    checked = logging.config.listen(9999, verify=lambda data: data)
    return unchecked, checked


def load_model(path):
    # ruleid: bandit:bandit.B614
    unsafe = torch.load(path)
    # ok: bandit:bandit.B614
    safe = torch.load(path, weights_only=True)
    return unsafe, safe


def download():
    # ruleid: bandit:bandit.B615
    floating = AutoModel.from_pretrained("example-org/example-model")
    # ok: bandit:bandit.B615
    pinned = AutoModel.from_pretrained("example-org/example-model", revision="0123456789abcdef0123456789abcdef01234567")
    return floating, pinned
