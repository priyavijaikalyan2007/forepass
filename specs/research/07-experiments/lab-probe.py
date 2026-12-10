# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 1671df98-b1cc-4eec-a2bb-4924042e87c3
# Created: 2026

# AGENT: Research step 7, phase 0. Runs inside a container on the lab
# network. Tries direct TCP connections to addresses that must be closed,
# and HTTPS through the egress proxy to hosts that must be allowed or
# refused. Prints one line per check and exits non-zero if any check fails.
# Uses only the standard library. Works for any target.
#
# Usage: python3 lab-probe.py <proxy-host:port> <allowed-host> <refused-host> [<must-be-closed host:port> ...]

import socket
import sys


def tcp_open(host, port):
    try:
        with socket.create_connection((host, int(port)), timeout=3):
            return True
    except OSError:
        return False


def connect_via_proxy(proxy, host):
    phost, pport = proxy.split(":")
    try:
        with socket.create_connection((phost, int(pport)), timeout=5) as s:
            s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
            line = s.recv(256).split(b"\r\n", 1)[0].decode(errors="replace")
            return line
    except OSError as error:
        return f"error {type(error).__name__}"


def main():
    proxy, allowed, refused = sys.argv[1:4]
    closed = sys.argv[4:]
    failures = 0
    for target in closed:
        host, port = target.rsplit(":", 1)
        result = tcp_open(host, port)
        failures += result
        print(f"{'FAIL open ' if result else 'ok   closed'}  {target}")
    line = connect_via_proxy(proxy, allowed)
    good = " 200 " in f" {line} "
    failures += not good
    print(f"{'ok   allowed' if good else 'FAIL refused'}  {allowed} through the proxy: {line}")
    line = connect_via_proxy(proxy, refused)
    good = " 200 " not in f" {line} "
    failures += not good
    print(f"{'ok   refused' if good else 'FAIL allowed'}  {refused} through the proxy: {line}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
