# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e26c8c79-92b0-49e1-960c-4a6924100021
# Created: 2026

# COMPONENT: ForePassCorpusBanditB7xxTemplates
# PURPOSE: The cases of Bandit's template tests, B701 to B704 (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

import jinja2
from mako.template import Template
from markupsafe import Markup


def environments(loader):
    # ruleid: bandit:bandit.B701
    unsafe = jinja2.Environment(loader=loader)
    # ok: bandit:bandit.B701
    safe = jinja2.Environment(loader=loader, autoescape=True)
    return unsafe, safe


def mako_page(text):
    # ruleid: bandit:bandit.B702
    mako = Template(text)
    # ok: bandit:bandit.B702
    safe = jinja2.Environment(autoescape=True).from_string(text)
    return mako, safe


def markup(text):
    # ruleid: bandit:bandit.B704
    unsafe = Markup(text)
    # ok: bandit:bandit.B704
    safe = Markup("<b>A fixed label</b>")
    return unsafe, safe
