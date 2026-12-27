<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 62407bf3-6943-4d05-b8e2-3067c1e7b684
Created: 2026
-->

<!-- AGENT: Attribution for the vendored elttam rules. -->

# elttam semgrep rules, vendored

- Source: https://github.com/elttam/semgrep-rules
- Commit: 2442685
- License: MIT (see the LICENSE file in this directory)

These rules are vendored unmodified for offline use. ForePass claims no
copyright over them. The generic, go, and java rule directories are included.

One file of the source is not here: `generic/jsp-likely-xss.yaml`. It uses the join mode,
which Opengrep 2.1.0 does not load, so the rule never ran (#485). Each other
file is as the source commit has it.
