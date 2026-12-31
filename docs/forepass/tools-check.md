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
| `watch` | `api.github.com`, `github.com`, `gitlab.ow2.org`, `opendev.org`, `registry-1.docker.io`, `auth.docker.io`, `ghcr.io`, `gcr.io`, `mcr.microsoft.com`, `pypi.org`, `registry.npmjs.org`, `api.nuget.org`, `azuresearch-usnc.nuget.org`, `azuresearch-ussc.nuget.org`, `hackage.haskell.org`, `repo1.maven.org`, `proxy.golang.org` | The state of each part against its baseline: its repository, license, tag, image tag, and maintainers. Each notice that a part is deprecated |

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

## Watching each part

The source `watch` compares each part with its baseline in
`tools.parts.toml`. Each change is an item of its own kind:

| Kind | What changed | From |
|---|---|---|
| `repository-archived` | The repository is archived, so its project makes no more fixes | GitHub's API |
| `repository-inactive` | The repository had no push for more days than `tools_check_inactive_days` allows. It is listed, and not an item, unless `tools_check_inactive = "item"` | GitHub's API |
| `repository-deprecated` | The repository's description, or the README of an inactive repository, says that the project is deprecated, abandoned, or superseded | GitHub's API |
| `package-deprecated` | The package's registry marks it as deprecated in its own field | The package's registry |
| `repository-moved` | GitHub names the repository by another name, with the same ID | GitHub's API |
| `repository-gone` | GitHub has no repository with the ID | GitHub's API |
| `owner-changed` | Another account or organization owns the repository | GitHub's API |
| `license-changed` | The default branch has a definite SPDX license that is not the baseline's | GitHub's API |
| `tag-moved`, `tag-gone` | The release tag names another commit, or no longer exists | git, on the repository |
| `image-newer-build` | A floating tag, such as `21-jdk-noble`, names a new build | The image's registry |
| `image-tag-moved`, `image-tag-gone` | A release's image tag, such as `v2.16.1`, names another digest, or no longer exists | The image's registry |
| `maintainers-changed` | A name was added to or removed from those that may publish the package | PyPI, npm, NuGet, or Hackage |

GitHub's API reads each repository once, by its ID, so a renamed repository
still answers. The source reads only GitHub's API for a repository's state. A
repository on another host, such as OW2's GitLab, is listed under "Not
covered" for these checks, though its tags are still checked.

No push for a year can mean that a tool is complete, not abandoned. So an
inactive repository is listed under "Listed", and it does not set the exit
status. What counts is the project's own notice that it is deprecated,
abandoned, or superseded. That notice is an item, whatever the activity.

Each registry gives its notice in a field of its own:

| Registry | Field |
|---|---|
| npm | `deprecated` on the pinned version |
| NuGet | `deprecation` in the pinned version's catalog entry, with its alternate package |
| Maven Central | `<relocation>` in the pinned version's `<distributionManagement>` |
| PyPI | `project-status` from PEP 792, a yanked pin, and the classifier `Development Status :: 7 - Inactive` |
| Go | The `// Deprecated:` comment in the newest version's `go.mod` |
| Hackage | Its list of deprecated packages |

A repository's description is read for a notice too. Its README is read only
when the repository is inactive, since a search of prose is less certain than
a registry's field. A line counts when it names the project, as "This project
is no longer maintained" or "TSLint is deprecated" does. It also counts when it
stands alone, as "# Deprecated!" does. A link, such as a URL with "archive" in
it, never counts.

GitHub names no SPDX license for some repositories. Their baseline license was
written from the license file, so only a definite license from GitHub can
differ from it.

git's `ls-refs` command asks the repository for the one tag, and ForePass
matches its name exactly. A tag that no longer exists is an item, not a clean
answer.

A tag in an image's reference floats: its owner moves it to each new build,
which often holds security fixes. An image pinned by its digest alone names
its release's tag in the record's field `image_tag`, and that tag should never
move. ForePass reads each tag's digest with an HTTP HEAD request. A registry
counts a GET of a manifest as a pull, and not a HEAD, so the check spends none
of your pulls. It never reads an image's layers. A registry's token comes from
that registry's own token host, which ForePass names.

A HEAD request gives no build date, so check that a newer build meets the
seven-day rule before ForePass pins it.

A new name among the maintainers can publish a release. ForePass's exact pins
keep a new release out until ForePass upgrades, so the item asks for a closer
look at the next upgrade. The first list in the record is from 29 December
2026, not from pin time. To accept a new list, clear the part's `maintainers`
and run the refresh script, which writes the list of the day. A new version of
a part clears its list, so the refresh writes the list of the new version.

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

An entry can cover an item of the source `watch` too. It names a `kind` in
place of an `advisory`. Some kinds have a state, such as a new license or a
new build. For those, it names the `state` that you reviewed, so the review
ends when the state changes again. For an image, `version` is the pinned
digest:

```toml
[[reviewed]]
parts = ["pathspec"]
version = "1.1.1"
kind = "license-changed"
state = "MIT"
reason = "The new license is MIT, which ForePass accepts."
reviewed = 2026-12-29
review_by = 2027-06-29
```

An entry stops applying, and its advisory counts again, in these cases:

- The part's pin is no longer the entry's `version`.
- A source names a fix past the pin.
- A source names a commit after the pinned one that fixes it.
- A release past the pin appears, which may hold a fix that no source names
  yet. The global setting `tools_reviewed_lapse_on_release = false` keeps
  the entry in this case.
- Its `review_by` date has passed.

- For an entry of a kind, the item's state is no longer the entry's `state`.

The report says which case applies. An entry that covers nothing of the run
is an item of the kind `reviewed-stale`, so that you remove it. For an
advisory, this counts only when OSV, the GitHub Advisory Database, and the
repository source each read each part. For a kind, it counts only when the
source `watch` read each part.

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
with status 3. With it, the report lists each host that it read, and a table
counts what each source checked.

## GitHub

The sources `ghsa`, `repository`, and `watch` read GitHub's API, which allows
about 60 calls an hour with no token. A full check makes more than 190. The global setting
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
- `tools-check.json`, the same items for tools. The JSON Schema
  `src/tool/forepass/schemas/forepass-tools-check.schema.json` defines it, and
  ForePass checks the data against it before it writes the file.

The report has three lists besides its items:

- **Listed**: something that a setting keeps from setting the exit status,
  such as an inactive repository with no notice.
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
| `tools_check_inactive_days` | A whole number of days, from 1 to 3650 | `365` |
| `tools_check_inactive` | `"list"` or `"item"`, for an inactive repository with no notice | `"list"` |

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

Each Python image pins every package that it holds, with its hash, in its
`requirements.txt`, and the pip that installs them in its `pip.txt`. So each
one is a part, and the command checks it. For example, the bandit image holds
bandit and the six packages that bandit needs, and the record holds all seven.

A package that npm or Ubuntu brings in is not a part, so the command does not
check it.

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
| `image_tag` | For an image pinned by its digest alone, its release's tag | A person, who checks the digest |
| `maintainers` | The names that may publish the package | PyPI, npm, NuGet, or Hackage |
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

- The packages that npm or Ubuntu bring in to an image are not parts, so no
  source checks them. A base image has no advisories of its own. Each package
  of a Python image is pinned, so it is a part.
- The VM's Ubuntu cloud image is pinned by its digest, and the command does not
  check it. The command checks the packages that ForePass adds to it.
