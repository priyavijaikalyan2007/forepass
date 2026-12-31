# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: c908f3a2-5855-4898-a5dd-1fbf2a5691d8
# Created: 2026

# COMPONENT: ForePassCorpusBanditB5xxTransport
# PURPOSE: The cases of Bandit's tests of TLS, keys, YAML, SSH, and SNMP, B501 to B509 (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

import ssl

import paramiko
import requests
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa
from pysnmp.hlapi import CommunityData, UsmUserData, usmAesCfb128Protocol, usmHMACSHAAuthProtocol


def fetch(url):
    # ruleid: bandit:bandit.B501
    unchecked = requests.get(url, verify=False, timeout=10)
    # ok: bandit:bandit.B501
    checked = requests.get(url, verify=True, timeout=10)
    return unchecked, checked


def wrap(sock):
    # ruleid: bandit:bandit.B502
    old = ssl.wrap_socket(sock, ssl_version=ssl.PROTOCOL_SSLv3)
    # ok: bandit:bandit.B502
    current = ssl.wrap_socket(sock, ssl_version=ssl.PROTOCOL_TLS_CLIENT)
    return old, current


# ruleid: bandit:bandit.B503
def connect_old(sock, version=ssl.PROTOCOL_SSLv2):
    return sock, version


# ok: bandit:bandit.B503
def connect(sock, version=ssl.PROTOCOL_TLS_CLIENT):
    return sock, version


def wrap_default(sock):
    # ruleid: bandit:bandit.B504
    old = ssl.wrap_socket(sock)
    # ok: bandit:bandit.B504
    current = ssl.create_default_context().wrap_socket(sock, server_hostname="example.com")
    return old, current


def keys():
    # ruleid: bandit:bandit.B505
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    # ok: bandit:bandit.B505
    strong = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return weak, strong


def read_settings(text):
    # ruleid: bandit:bandit.B506
    unsafe = yaml.load(text)
    # ok: bandit:bandit.B506
    safe = yaml.safe_load(text)
    return unsafe, safe


def ssh(client: paramiko.SSHClient):
    # ruleid: bandit:bandit.B507
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    # ok: bandit:bandit.B507
    client.set_missing_host_key_policy(paramiko.RejectPolicy())


def snmp_v1():
    # ruleid: bandit:bandit.B508
    return CommunityData("public", mpModel=0)


def snmp_v3(auth_key, privacy_key):
    # ruleid: bandit:bandit.B509
    open_user = UsmUserData("monitor")
    # ok: bandit:bandit.B508, bandit:bandit.B509
    secure_user = UsmUserData("monitor", auth_key, privacy_key, authProtocol=usmHMACSHAAuthProtocol,
                              privProtocol=usmAesCfb128Protocol)
    return open_user, secure_user
