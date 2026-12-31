# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 85a0bc6e-ed7a-4720-a0cb-0a4c6e11d9f2
# Created: 2026

# COMPONENT: ForePassCorpusBanditB4xxImports
# PURPOSE: The cases of Bandit's blocklisted imports, B401 to B415 (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

# ruleid: bandit:bandit.B401
import telnetlib
# ruleid: bandit:bandit.B402
import ftplib
# ruleid: bandit:bandit.B403
import pickle
# ruleid: bandit:bandit.B404
import subprocess
# ruleid: bandit:bandit.B405
import xml.etree.ElementTree
# ruleid: bandit:bandit.B406
import xml.sax
# ruleid: bandit:bandit.B407
import xml.dom.expatbuilder
# ruleid: bandit:bandit.B408
import xml.dom.minidom
# ruleid: bandit:bandit.B409
import xml.dom.pulldom
# ruleid: bandit:bandit.B411
import xmlrpc.client
# ruleid: bandit:bandit.B412
from wsgiref.handlers import CGIHandler
# ruleid: bandit:bandit.B413
import Crypto.Cipher
# ruleid: bandit:bandit.B415
import pyghmi.ipmi
# ok: bandit:bandit.B401, bandit:bandit.B402, bandit:bandit.B403, bandit:bandit.B404, bandit:bandit.B405
# ok: bandit:bandit.B406, bandit:bandit.B407, bandit:bandit.B408, bandit:bandit.B409, bandit:bandit.B411
# ok: bandit:bandit.B412, bandit:bandit.B413, bandit:bandit.B415
import json

MODULES = (telnetlib, ftplib, pickle, subprocess, xml, xmlrpc, CGIHandler, Crypto, pyghmi, json)
