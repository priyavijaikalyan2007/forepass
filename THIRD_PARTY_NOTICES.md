<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-FileCopyrightText: 2026 Outcrop Inc, WA, USA. Priya & Vijai Kalyan.
SPDX-License-Identifier: GPL-3.0-or-later
Repository: ForePass
File GUID: 4b77f45b-a530-4dbc-8a3f-f172a5eae9d5
Created: 2026
-->

<!-- AGENT: Notices for third-party material that this repository holds. -->

# Third-party notices

The copied coding-agent instruction library and repository tooling originate from:
https://github.com/priyavijaikalyan2007/instructions

Copyright (c) 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
Copyright (c) 2026 Outcrop Inc

These copied materials retain the MIT license in instructions/LICENSE.
Their existing file notices remain applicable, including the copied agent entries, guides, templates, and scripts.
The license texts under instructions/templates/repository/licenses/ retain their own notices.
New project material follows the root LICENSE, subject to existing third-party and file-specific notices.

Add a notice here when the repository or a ForePass release includes other third-party material.

## Vendored Opengrep rule packs (under rules/opengrep/vendor)

These community rule packs are vendored unmodified under the MIT license. Each
keeps its own LICENSE and NOTICE.md in its directory.

- elttam/semgrep-rules (commit 2442685), MIT, https://github.com/elttam/semgrep-rules
- dgryski/semgrep-go (commit db0227c), MIT, https://github.com/dgryski/semgrep-go
- federicodotta/semgrep-rules (commit 51b9b69), MIT, https://github.com/federicodotta/semgrep-rules

## TruffleHog's detector table (corpus/trufflehog-detectors.toml)

The fixture corpus holds a table of the default detectors of TruffleHog, with
each one's keywords and patterns. `scripts/corpus_trufflehog_table.py` derives
it from TruffleHog's source at the pinned tag. The keywords and the patterns
are TruffleHog's work.

- Source: https://github.com/trufflesecurity/trufflehog, at the tag that the
  table's `version` names
- License: the GNU Affero General Public License, version 3. Its text is
  `corpus/trufflehog-detectors.LICENSE.txt`, as the Free Software Foundation
  publishes it.

The table keeps that license. ForePass claims no copyright over the keywords
or the patterns. ForePass's code that reads the table, and the script, stay
under GPL-3.0-or-later.

## Tools and packages that this repository does not ship

ForePass runs third-party scanners, and its image recipes install third-party packages.
The repository holds no copy of them, so this file gives them no notice.

- `tools.lock` pins each scanner by version and digest, and records its license class.
- Each `containers/<tool>/` folder pins the packages that its image installs when a user builds it.
- The `dev` extras in `pyproject.toml` are test tools that a developer installs.
- The `forepass` command has no runtime dependency outside the Python standard library.
