<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-FileCopyrightText: 2026 Outcrop Inc, WA, USA. Priya & Vijai Kalyan.
SPDX-License-Identifier: GPL-3.0-or-later
Repository: ForePass
File GUID: 15d2b82a-7f43-4023-99bc-1a395b6e2b48
Created: 2026
-->

<!-- AGENT: Private vulnerability reporting, assessment scope, and disclosure expectations. -->

# Security policy for ForePass

## Supported versions

Report security issues against the current main branch or the latest release.
Include the exact version and the source Git SHA when available.
The project does not publish a guaranteed security-support period for older builds.
The maintainer will assess whether a report also applies to current source.

## Private vulnerability reporting

Use [GitHub private vulnerability reporting](https://github.com/priyavijaikalyan2007/forepass/security/advisories/new).
The feature was enabled on 15 December 2026, and the GitHub API confirmed it on that date.
GitHub requires an account to submit a private report.
If you cannot use the form, email admin+security@outcrop.us.
Do not disclose vulnerabilities, secrets, or private customer content in a public issue.

Include affected versions, reproduction steps, impact, and relevant environment details.

## Scope and response

This policy covers the `forepass` command and its source in this repository.
It also covers the image recipes under `containers/`, the rule packs under `rules/`, and each ForePass package when it ships.
Report a defect in a third-party scanner or dependency to its maintainer, and explain any impact on ForePass.

Outcrop Inc owns triage and assigns maintainers as needed.
The project does not promise acknowledgment, remediation, or release within a fixed period.
Maintainers use the private report to clarify impact, reproduce the issue, and coordinate a fix and disclosure.
Share only the information needed to reproduce the issue. Use synthetic data where possible.
Do not send credentials, private source code, or scan reports from a real target.
Discuss public disclosure timing and attribution with the maintainer before publication.
Maintainers will ask for your preferred credit before naming you in a public advisory.
