<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 4896e2fd-c592-450e-8696-e206880c2a8e
Created: 2026
-->

<!-- AGENT: User documentation for the osv-scanner runner: its grant, its database, its files, its findings, and its limits. -->

# Dependencies with osv-scanner

osv-scanner is Google's scanner for dependencies with known vulnerabilities.
It reads the dependency files of a project, such as `package-lock.json`,
`Cargo.lock`, or `pom.xml`. It then looks each name and version up in the OSV
database. That database gathers the advisories of each ecosystem, such as the
GitHub Advisory Database, PyPA, RustSec, and the Go vulnerability database.

ForePass runs osv-scanner 2.7.1 in `forepass code`. Each finding is row T02-01
of category 2, "Supply chain and system". For Java, ForePass also runs
[Dependency-Check](dependencies-dependency-check.md) as a second opinion. When
both tools report the same CVE of the same package version, the report shows
one row that names both.

## The grant

osv-scanner needs the OSV database, and the database needs the network once.
ForePass uses the network only with a grant in the target's own
`forepass.toml`:

```toml
[network]
osv = "download"
```

Without the grant, osv-scanner does not run, and `not-tested.md` says how to
grant it. The run then exits with status 4, since the check waits for the grant.
To keep osv-scanner off and exit 0, set `osv = "none"`. See [Checks that wait for a setting](configuration.md#checks-that-wait-for-a-setting). A grant in a global or a user file has no effect, under the
permission rule of [Configuration](configuration.md).

## How it runs

Each run has two steps, each in a hardened container. Neither container runs as
root, and neither can gain privileges.

1. ForePass finds the ecosystems of the target's dependency files, such as npm
   and Maven. For each one, it writes a seed file that names one well-known
   package. With the network, osv-scanner reads only the seed files, and
   downloads the database of each ecosystem. No name or version of your
   project leaves your machine.
2. With no network, osv-scanner reads copies of your dependency files, and
   checks them against the downloaded database.

osv-scanner downloads each database from
`osv-vulnerabilities.storage.googleapis.com`. It keeps the databases in
`osv-db/` of the output folder, outside each run folder. ForePass writes a
`.gitignore` there, so git never commits the databases. On a later run, it
asks the server for each database's CRC32C hash. It downloads a database again
only when the hash differs, so a run always checks against the current
advisories. The summary gives the date of the last download, in UTC.

The containers see only the copies and the seed files, never your source. The
copies live in the run's scratch folder, and ForePass deletes them when the
step ends.

osv-scanner writes its JSON report on each normal exit, even when it finds
nothing. With no package, or with no database for any ecosystem, it writes
nothing, and the run treats that as its answer. Any other output that is not
its report means that the check did not complete.

## Which files it reads

ForePass reads each dependency file that osv-scanner 2.7.1 supports, in each
folder of the scan scope:

| Ecosystem | Files |
|---|---|
| npm | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` |
| PyPI | `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `pdm.lock`, `pylock.toml`, `uv.lock` |
| Maven | `pom.xml`, `gradle.lockfile`, `buildscript-gradle.lockfile`, `gradle/verification-metadata.xml` |
| Go | `go.mod` |
| crates.io | `Cargo.lock` |
| RubyGems | `Gemfile.lock`, `gems.locked` |
| Packagist | `composer.lock` |
| NuGet | `packages.lock.json`, `packages.config`, `<NAME>.deps.json` |
| Pub | `pubspec.lock`, `package_config.json` |
| Hex | `mix.lock` |
| Hackage | `cabal.project.freeze`, `stack.yaml.lock` |
| CRAN | `renv.lock` |

A lock file gives the exact version of each dependency, so prefer one where
your ecosystem has it. A manifest, such as a `requirements.txt` with a range,
gives the version that osv-scanner can read from it. That may not be the
version that your build installs.

OSV publishes no database for ConanCenter. So a `conan.lock` is not checked,
and the run names it as not checked. A file over 16 MB is not checked either.
Nor is a file that osv-scanner could not read, or a file of an ecosystem whose
database did not load.

The summary names each such file. An earlier finding in such a file counts as
not checked, not as fixed. When a database could not be downloaded again,
osv-scanner uses its earlier copy, and the summary says so.

## Maven projects

With no network, osv-scanner reads only the direct dependencies of a `pom.xml`.
It does not resolve the dependencies of a dependency. It also drops a
dependency whose version comes from a BOM, the `dependencyManagement` of an
imported POM.

So ForePass also reads the versions that its own Java build resolved. For each
module that the build compiled, Maven lists each dependency with its scope.
ForePass passes those exact versions to osv-scanner. They include the
dependencies of a dependency, and the versions that a BOM manages. A finding of
such a version names the module's `pom.xml`, and says that the version may come
through another dependency. Run `mvn dependency:tree` in the module to see
which one.

The Java build needs its own grant, `maven = "resolve"`. See
[The Java build](java-build.md). Without it, the summary says that the
transitive Maven dependencies were not read. A module that did not compile is
named in the summary, and its earlier transitive findings count as not checked,
not as fixed. So is a `pom.xml` that no Maven build of ForePass read, such as
one outside each reactor.

## Gradle projects

osv-scanner reads a Gradle project's `gradle.lockfile`, if it has one. Most
Gradle projects have none, so ForePass also reads the versions that its own
Gradle build resolved, with the grant `gradle = "resolve"`. The build gives each
dependency a scope from the classpaths that hold it, as
[ForePass's own Gradle build](java-build.md#forepasss-own-gradle-build) says.
A finding of such a version names the project's `build.gradle` or
`build.gradle.kts`. Run `gradle dependencies` in the project to see which
dependency brings it.

Without the grant, or when Gradle cannot configure the build, the summary
names the Gradle files that were not read. Their earlier findings count as not
checked, not as fixed.

A project whose classpaths Gradle could not all resolve counts the same way.
The summary names it.

## What it reports

osv-scanner groups the advisories of each package that name the same
vulnerability, such as a GitHub advisory and its CVE. ForePass reports one
finding for each group of each package version, in each file:

```text
web/package-lock.json:3: lodash 4.17.15 has a known vulnerability,
GHSA-29mw-wpgm-hmr9, CVE-2020-28500, of CVSS score 5.3. Regular Expression
Denial of Service (ReDoS) in lodash. Fixed in 4.17.21.
```

| Field | Meaning |
|---|---|
| Rule | `osv-scanner.vulnerable-dependency` |
| Level | Error for a CVSS score of 7.0 or more, otherwise warning. A group with no score is a warning |
| Line | The first line of the file that names the package, when ForePass finds it |
| Message | The advisory identifiers, the score, the advisory's summary, and the versions that fix it. It also says when an affected range has no fixed version. It names a dependency group, or a Maven scope other than `compile` |

ForePass reports each dependency, as osv-scanner does, and names its group. So
a test dependency, such as `junit` in the `test` scope, or an npm package in
`devDependencies`, gives a finding too. Its message says "It is a test
dependency" or "It is a dev dependency".

The fingerprint is the ecosystem, the package, the version, and the first
advisory identifier. So a finding is the same across runs, and it is fixed when
you upgrade the package.

## Your osv-scanner.toml

osv-scanner reads an `osv-scanner.toml` from the folder of each dependency
file. ForePass applies the settings that describe your project, and drops the
settings that hide findings:

| ForePass applies | ForePass drops |
|---|---|
| `GoVersionOverride` and `ScanGoModVersion` | `IgnoredVulns` and `PackageOverrides`, which hide a vulnerability or a package |

The summary names each file whose hiding settings ForePass dropped. Each such
file is also a note in category 12, as for the settings files of the other
tools. See [Configuration](configuration.md). You may
decide not to fix a finding. Then add it to the register of
[Accepted risks](accepted-risks.md), with a reason and a review date.

## The image

osv-scanner runs from a self-built image, `forepass/osv-scanner:2.7.1`. It
holds the release binary from Google's GitHub release `v2.7.1`, on the Temurin
21 base image that ForePass uses for its Java tools. The build checks the
binary's SHA-256. The binary's build provenance was also checked, with
`gh attestation verify` against the release's Sigstore bundle. It says that the
binary was built from Google's repository at the tag `v2.7.1`.

Build it with:

```bash
./containers/osv-scanner/build.sh
```

`./build.sh images` builds it with the other self-built images.

## Run it

```bash
forepass code <FOLDER>
```

With the grant in `<FOLDER>/forepass.toml`, the run downloads or refreshes the
database, then scans. The summary row of osv-scanner says how many files it
read, how many vulnerable versions it found, and what it could not check.
