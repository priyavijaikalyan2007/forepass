# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d235ec0c-fa69-43af-95e4-aa063cbdcf33
# Created: 2026

# COMPONENT: ForePassCorpusBanditB3xxCalls
# PURPOSE: The cases of Bandit's blocklisted calls, B301 to B324 (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

import ast
# ruleid: bandit:bandit.B402
import ftplib
import hashlib
import json
import marshal
# ruleid: bandit:bandit.B403
import pickle
import random
import secrets
import ssl
# ruleid: bandit:bandit.B401
import telnetlib
import tempfile
import urllib.parse
import urllib.request
# ruleid: bandit:bandit.B407
import xml.dom.expatbuilder
# ruleid: bandit:bandit.B408
import xml.dom.minidom
# ruleid: bandit:bandit.B409
import xml.dom.pulldom
# ruleid: bandit:bandit.B405
import xml.etree.cElementTree
# ruleid: bandit:bandit.B405
import xml.etree.ElementTree
# ruleid: bandit:bandit.B406
import xml.sax
# ruleid: bandit:bandit.B406
import xml.sax.expatreader

import defusedxml.ElementTree
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from django.utils.html import escape
from django.utils.safestring import mark_safe


def load(data):
    # ruleid: bandit:bandit.B301
    unsafe = pickle.loads(data)
    # ok: bandit:bandit.B301
    safe = json.loads(data)
    return unsafe, safe


def load_code(data):
    # ruleid: bandit:bandit.B302
    unsafe = marshal.loads(data)
    # ok: bandit:bandit.B302
    safe = json.loads(data)
    return unsafe, safe


def digests():
    # ruleid: bandit:bandit.B303
    weak = hashes.MD5()
    # ok: bandit:bandit.B303
    strong = hashes.SHA256()
    return weak, strong


def ciphers(key, nonce):
    # ruleid: bandit:bandit.B304
    weak = Cipher(algorithms.ARC4(key), mode=None)
    # ok: bandit:bandit.B304
    strong = Cipher(algorithms.AES(key), modes.GCM(nonce))
    return weak, strong


def modes_of(key, nonce):
    # ruleid: bandit:bandit.B305
    weak = Cipher(algorithms.AES(key), modes.ECB())
    # ok: bandit:bandit.B305
    strong = Cipher(algorithms.AES(key), modes.CBC(nonce))
    return weak, strong


def scratch_names():
    # ruleid: bandit:bandit.B306
    racy = tempfile.mktemp()
    # ok: bandit:bandit.B306
    handle, safe = tempfile.mkstemp()
    return racy, handle, safe


def evaluate(text):
    # ruleid: bandit:bandit.B307, opengrep:forepass.python.dangerous-eval
    unsafe = eval(text)
    # ok: bandit:bandit.B307, opengrep:forepass.python.dangerous-eval
    safe = ast.literal_eval(text)
    return unsafe, safe


def render(text):
    # ruleid: bandit:bandit.B308, bandit:bandit.B703
    unsafe = mark_safe(text)
    # ok: bandit:bandit.B308, bandit:bandit.B703
    safe = escape(text)
    return unsafe, safe


def open_url(url):
    # ruleid: bandit:bandit.B310
    page = urllib.request.urlopen(url)
    # ok: bandit:bandit.B310
    parts = urllib.parse.urlparse(url)
    return page, parts


def tokens():
    # ruleid: bandit:bandit.B311
    guess = random.random()
    # ok: bandit:bandit.B311
    token = secrets.token_hex(16)
    return guess, token


def remote_shell(host):
    # ruleid: bandit:bandit.B312
    plain = telnetlib.Telnet(host)
    # ok: bandit:bandit.B312
    secure = ssl.create_connection((host, 22))
    return plain, secure


def parse_documents(path):
    # ruleid: bandit:bandit.B313
    first = xml.etree.cElementTree.parse(path)
    # ruleid: bandit:bandit.B314
    second = xml.etree.ElementTree.parse(path)
    # ruleid: bandit:bandit.B315
    third = xml.sax.expatreader.create_parser()
    # ruleid: bandit:bandit.B316
    fourth = xml.dom.expatbuilder.parse(path)
    # ruleid: bandit:bandit.B317
    fifth = xml.sax.parse(path, None)
    # ruleid: bandit:bandit.B318
    sixth = xml.dom.minidom.parse(path)
    # ruleid: bandit:bandit.B319
    seventh = xml.dom.pulldom.parse(path)
    # ok: bandit:bandit.B313, bandit:bandit.B314, bandit:bandit.B315, bandit:bandit.B316
    # ok: bandit:bandit.B317, bandit:bandit.B318, bandit:bandit.B319
    safe = defusedxml.ElementTree.parse(path)
    return first, second, third, fourth, fifth, sixth, seventh, safe


def transfer(host):
    # ruleid: bandit:bandit.B321
    plain = ftplib.FTP(host)
    # ok: bandit:bandit.B321
    secure = ftplib.FTP_TLS(host)
    return plain, secure


def contexts():
    # ruleid: bandit:bandit.B323
    unverified = ssl._create_unverified_context()
    # ok: bandit:bandit.B323
    verified = ssl.create_default_context()
    return unverified, verified


def fingerprints(data):
    # ruleid: bandit:bandit.B324
    weak = hashlib.md5(data)
    # ok: bandit:bandit.B324
    checksum = hashlib.md5(data, usedforsecurity=False)
    return weak, checksum
