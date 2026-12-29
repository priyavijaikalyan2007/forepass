<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 966a0912-d9ee-465c-803b-e1f381b5fabd
Created: 2026
-->

<!-- AGENT: User documentation for `forepass tools check`, and the global settings tools_check_network and
github_login. -->

# Checking ForePass's own tools

ForePass pins each tool that it runs, by version and digest, in `tools.lock`.
A pin can go stale. A new advisory can name a pinned version, or a package can
leave its archive. `forepass tools check` reads public services about those
pins, and it reports each one that needs a look.

```sh
forepass tools check --out tools-report
```

The command starts no action. It never changes `tools.lock`, and it writes only
to the folder of `--out`. Without `--out`, it prints the report and writes no
file.

## What it checks

| Source | Host | What it checks |
|---|---|---|
| `ubuntu` | `api.launchpad.net` | Each package pin of the [test VM](test-vm.md), and each Ubuntu package that a self-built image pins, such as `git` in the Java build image |
| `osv` | `api.osv.dev` | The advisories of each part's package, and of its recorded commit |
| `ghsa` | `api.github.com` | The advisories of each part's package in the GitHub Advisory Database |
| `repository` | `api.github.com` | The advisories that each part's own repository publishes on GitHub |
| `nvd` | `services.nvd.nist.gov` | The severity of each CVE that the other sources find |
| `kev` | `www.cisa.gov` | Whether CISA's catalog lists a CVE as exploited |

Each source runs by default. The option `--source osv` reads that source
alone. Repeat it to name more.

The sources check each part of each tool. See "What ForePass records about
each tool", below.

## Advisories

The sources `osv`, `ghsa`, and `repository` each find the advisories that
affect a pinned version. They come from different groups, so one can show what
another misses, and an advisory that two of them show counts once.

- **OSV** reads each package by its package URL, such as
  `pkg:maven/org.pitest/pitest@1.31.0`. It also reads each recorded commit.
  OSV turns the CVEs that NVD publishes into ranges of commits, so this finds a
  CVE of a release that no package registry holds.
- **The GitHub Advisory Database** reads each package of Maven, PyPI, npm,
  NuGet, or Go.
- **The repository's own advisories** matter most for a release. On
  28 December 2026, the advisories of PMD and Opengrep were there, and not in
  either database.

A repository's advisory names packages and versions in its own words. ForePass
applies one when it names the part's package, or, for a release, the
repository or a package that the release holds. For example, PMD's release
holds each package of `net.sourceforge.pmd`. When ForePass cannot read a range,
the report says so, as an `advisory-unread` item. It never drops it.

Each advisory in the report names its IDs, its summary, its severity, and its
sources. It names the version that fixes it, and when that version came out.
A version less than seven days old is too new for ForePass to pin, so the
report says when it will be old enough:

```text
- **pmd 7.30.0, a part of pmd** (advisory): GHSA-g9qq-q6c7-6pfr: XSS via
  unescaped file name in CPD's Markdown format. Severity low. From repository.
  7.31.0 fixes it. It was released on 2026-12-28, so the seven-day rule holds
  it until 2027-01-04.
```

For a fix's release date, the command reads the part's own registry: Maven
Central, PyPI, npm, NuGet, the Go module proxy, Hackage, or GitHub's releases.

A record can lag behind its project. On 28 December 2026, no source named a
fix for CVE-2026-142207, though PyYAML 6.0.5 fixed it. So when no source names
a fix, the report names the newest release past the pin, from the part's
registry. Check that release's notes for a fix.

NVD gives each CVE's severity. The global setting `tools_check_nvd_cpe = true`
also searches NVD by each part's CPE, which is NVD's own name for a product.
The record holds the CPEs of each part, or `none`. A CPE rarely matches a
package's name, so each one was chosen by hand from NVD's dictionary, which a
script searched by the part's names. An Ubuntu package has `none`, since
Ubuntu fixes a package without a new upstream version. The setting is off by
default.

NVD's search returns CVEs whose criteria name other versions, so ForePass
reads each CVE's own configuration. It keeps a CVE only when a vulnerable
criterion names the pinned version, or a range that holds it. A criterion with
the version `-` names no version, so it does not apply.

NVD allows five calls in 30 seconds, so ForePass waits six and a half seconds
between them.

Launchpad is Ubuntu's own record of its archive. For each pin, it gives each
build that Ubuntu publishes, in each pocket, such as Updates or Security. The
report names two kinds of pin:

- A **replaced pin**, which Ubuntu no longer publishes in a pocket that
  ForePass's apt reads. The VM and the images read Release, Updates,
  Backports, and Security, but not Proposed. `forepass init` cannot create the
  VM, or the build script cannot build the image, until ForePass has a newer
  pin. The report names each build that Ubuntu publishes now.
- A **newer build**, which Ubuntu publishes in Updates or Security beside the
  pinned one. A build in Security fixes a vulnerability.

For example:

```text
- **the test VM's package uidmap** (replaced-pin): ForePass pins uidmap
  1:4.13+dfsg1-4ubuntu3.0. For arm64, amd64, Ubuntu noble publishes it in no
  pocket that the VM reads: Release, Updates, Backports, or Security. ...
```

ForePass compares versions in Debian's order, as `dpkg` does. A package can
have an older build in one pocket and a newer one in another. Only a newer
build counts.

## Reviewed advisories

Some advisories have no fix yet, and some do not reach ForePass. Each of them
would fail every run, and a new advisory would hide among them. The file
`tools.reviewed.toml`, beside `tools.lock`, records each one that a person
reviewed:

```toml
[[reviewed]]
parts = ["gitleaks"]
version = "v8.30.1"
advisory = "CVE-2026-124039"
reason = "ForePass runs gitleaks with --report-path -, so gitleaks writes no report file."
reviewed = 2026-12-29
review_by = 2027-03-29
```

An entry covers an advisory when the advisory's IDs hold its `advisory`, and
its `parts` name each part of the advisory. The report lists each covered
advisory under "Reviewed", with the reason, and it does not set the exit
status.

An entry stops applying, and its advisory counts again, in these cases:

- The part's pin is no longer the entry's `version`.
- A source names a fix past the pin.
- A source names a commit after the pinned one that fixes it.
- A release past the pin appears, which may hold a fix that no source names
  yet. The global setting `tools_reviewed_lapse_on_release = false` keeps
  the entry in this case.
- Its `review_by` date has passed.

The report says which case applies. An entry that covers no advisory of the
run is an item of the kind `reviewed-stale`, so that you remove it. This
counts only when OSV, the GitHub Advisory Database, and the repository source
each read each part.

Write only a reason that you verified, such as from ForePass's own code.

## The network

The command contacts no service until you allow it. The global setting
`tools_check_network = true` allows it:

```toml
tools_check_network = true
```

The command sends only the names, versions, and commits of ForePass's own
tools, such as `uidmap`. It sends nothing about your code or your machine. Each request names
the client `forepass-tools-check`, and nothing more. The command reads only the
hosts that its report names, over HTTPS, and a redirect to another host stops
the request.

The advisory sources also read each part's registry, for the date of a fix and
for the newest release. These hosts are `repo1.maven.org`, `pypi.org`,
`registry.npmjs.org`, `api.nuget.org`, `proxy.golang.org`,
`hackage.haskell.org`, `api.launchpad.net`, and `api.github.com`.

Without the setting, the command says which hosts it would read, and it exits
with status 3.

## GitHub

The sources `ghsa` and `repository` read GitHub's API, which allows about 60
calls an hour with no token. A full check makes more than 130. The global setting
`github_login` chooses how the command calls it:

| Value | What it does |
|---|---|
| `"none"` | Sends no token. This is the default |
| `"token"` | Sends the token in the environment variable `FOREPASS_GITHUB_TOKEN` |
| `"current"` | Sends the token of the GitHub CLI's current login, from `gh auth token` |

ForePass sends a token only to `api.github.com`. It never stores or prints the
token.

When GitHub refuses a call for its limit, ForePass makes no more calls to it in
that run. Each part that GitHub did not check is listed under "Not checked",
with the setting that raises the limit.

## The report

With `--out`, the command writes two files:

- `tools-check.md`, the report for people.
- `tools-check.json`, the same items for tools.

The report has two lists besides its items:

- **Not checked**: a part that a source failed to check, such as when a
  service did not answer. It never counts as clean.
- **Not covered**: a part that a source has nothing to read for, such as a
  base image for OSV. It is not a failure, and it does not change the exit
  status.

Each list gives one line for each source and reason, with the parts that it
names.

| Exit status | Meaning |
|---|---|
| 0 | Each part was checked, and nothing needs a look |
| 1 | Something needs a look, or the command failed, such as on a setting that is not valid. The message says which |
| 2 | A usage problem, or `forepass tools upgrade`, which is not built yet |
| 3 | Nothing needs a look, but some part was not checked |

## Settings

Only the global file may set these, since the command has no target. A
per-target `forepass.toml` that sets one fails.

| Setting | Values | Default |
|---|---|---|
| `tools_check_network` | `true` or `false` | `false` |
| `github_login` | `"none"`, `"token"`, or `"current"` | `"none"` |
| `tools_check_nvd_cpe` | `true` or `false` | `false` |
| `tools_reviewed_lapse_on_release` | `true` or `false` | `true` |

The option `--global-config` names the global file. See
[Configuration](configuration.md).

## What ForePass records about each tool

`tools.parts.toml`, beside `tools.lock`, records each part of each tool. A
part is a package or an image that a tool is made of:

- For a tool that runs an upstream image, such as gitleaks, the parts are the
  image, by its digest, and the tool's own package.
- For an image that ForePass builds, such as the PIT image, the parts are what
  its Dockerfile and build script name. That means the base image, and each
  jar, Python, npm, NuGet, or Ubuntu package.
- ForePass itself is a user of parts too. Each runtime dependency in its
  `pyproject.toml`, such as PyYAML, is a part that `forepass` uses. ForePass
  reads each target's YAML with PyYAML, so its advisories matter as much as a
  tool's.

A package that pip, npm, or Ubuntu brings in is not a part, so the command
does not check it. For example, the bandit image's Dockerfile names bandit
alone, and pip installs six more packages. The record holds bandit, and not
the six.

Each part names its package by a package URL, such as
`pkg:maven/org.pitest/pitest@1.31.0`. Beside it, the record holds the part's
baseline: what its sources showed when ForePass pinned it.

| Field | What it holds | Its source |
|---|---|---|
| `repository` | The source repository | The part's registry, such as Maven Central or PyPI |
| `tag`, `commit` | The release tag, and the commit that it named | `git ls-remote` |
| `license` | The SPDX license at the tag | GitHub's API, or the license file when GitHub names none |
| `declared_license` | The license that the registry declares | The part's registry |
| `owner_id`, `repository_id` | The IDs of the owner and the repository | GitHub's API |
| `note` | Why a field is empty, or where a value written by hand came from | ForePass |
| `bundles` | For a release, the packages that it holds, such as `net.sourceforge.pmd:*` | A person |
| `cpe` | The part's CPEs in NVD's dictionary, or `none` | A person |
| `by_hand` | The fields that a person wrote, such as a license read from the license file | ForePass |

An ID stays the same when a repository is renamed or moved. So a later check
can tell a move from a new repository of the same name. For an annotated tag,
`commit` is the commit that the tag points at, not the tag itself.

A test checks that the record holds each pin of each Dockerfile, build
script, requirements file, `package.json`, and `tools.lock`. It also checks
that each file that a part names holds that part.

To refresh the baseline after a pin changes, run this from the repository root,
then review the diff:

```sh
.venv/bin/python scripts/refresh_tool_parts.py --github-login current
```

The option `--github-login` takes the same values as the setting
`github_login`. The script keeps each value that the record holds, and it
prints each one that a source now shows otherwise. When a part's version no
longer matches its tag, the pin changed. The script then clears the old
baseline, even a value written by hand, and fills it again.

## Limits

- The state of each part's repository, such as an archived repository or a
  moved tag, comes next (#492).
- The packages that pip, npm, or Ubuntu bring in to an image are not parts, so
  no source checks them. A base image has no advisories of its own.
- The VM's Ubuntu cloud image is pinned by its digest, and the command does not
  check it. The command checks the packages that ForePass adds to it.
