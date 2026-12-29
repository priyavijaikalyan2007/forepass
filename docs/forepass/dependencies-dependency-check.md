<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: d73002b1-5200-4d97-8af4-17855418baee
Created: 2026
-->

<!-- AGENT: User documentation for the Dependency-Check runner: its grant, its data sources, its jars, its findings, its noise, and its limits. -->

# Dependencies with Dependency-Check

OWASP Dependency-Check is a scanner for dependencies with known
vulnerabilities. It reads jar files, and it finds the product that each jar
holds, as the NVD names it. Then it looks that product and its version up in
the NVD data. The NVD is the National Vulnerability Database of NIST.

ForePass runs Dependency-Check 13.1.0 in `forepass code`, as a second opinion
after [osv-scanner](dependencies-osv-scanner.md). The two tools use different
data and different matching, so each finds some advisories that the other
misses. Each finding is row T02-01 of category 2, "Supply chain and system".

## The grant

Dependency-Check needs the NVD data, and the data needs the network. ForePass
uses the network only with a grant in the target's own `forepass.toml`:

```toml
[network]
nvd = "download"
```

Without the grant, Dependency-Check does not run, and `not-tested.md` says how
to grant it. The run then exits with status 4, since the check waits for the
grant. To keep Dependency-Check off and exit 0, set `nvd = "none"`. See [Checks that wait for a setting](configuration.md#checks-that-wait-for-a-setting). A grant in a global or a user file has no effect, under the
permission rule of [Configuration](configuration.md). The grant is apart from
the grant of osv-scanner, `osv = "download"`, because the two tools contact
different hosts.

The value of the grant chooses where the NVD data comes from:

| Value | Source | Notes |
|---|---|---|
| `download` | The mirror of the Dependency-Check project, on `dependency-check.github.io` | The default. The project builds it each day from the NVD API, on a best-effort basis. It needs no key. When the NVD API is down, the mirror goes stale |
| `nvd-feeds` | The NVD's own JSON 2.0 feeds, on `nvd.nist.gov` | It needs no key. The project's documentation says that these feeds have been stale for one to two weeks at times, and slow under load |
| `nvd-api` | The NVD API, on `services.nvd.nist.gov` | It needs a free NVD API key, in the environment variable `NVD_API_KEY` |

With `nvd-api`, ForePass reads the key only from the environment of the
`forepass` process. It never reads the key from a `forepass.toml`. It passes
the variable to the container by name, so the key never shows in a command
line. Inside the container, the key goes into a file on the temporary file
system, which only the container's user can read. No report holds the key.
Without the variable, Dependency-Check does not run, and the summary says why.

Each source also fetches two lists. One is the CISA catalog of known exploited
vulnerabilities, from `www.cisa.gov`. The other is the Dependency-Check
project's own list of false positives, from `dependency-check.github.io`.

## How it runs

Each run has two steps, each in a hardened container. Neither container runs as
root, and neither can gain privileges.

1. With the network, Dependency-Check refreshes the NVD data. Its container
   gets no file of your project, only the data folder. The first download takes
   under a minute from the mirror, and makes a database of about 270 MB. A
   later refresh downloads only the feed files that changed since the last one.
2. With no network, Dependency-Check reads the jars, and checks them against
   the data.

ForePass keeps the data in `nvd-db/` of the output folder, outside each run
folder. ForePass writes a `.gitignore` there, so git never commits the data.

The refresh runs on a copy of the data. Only a refresh that finishes replaces
the database. So a refresh that fails or stops leaves the earlier database
whole. Then the scan uses the earlier data, and the summary says so. The scan
also runs on a copy of the data, and the summary gives the date when the NVD
data was last changed.

The copies live in the run's scratch folder, and ForePass deletes them when the
step ends.

## Which files it reads

Dependency-Check reads jar files, not a `pom.xml`. So ForePass gives it two
kinds of files:

- The jars on the classpath of each module that ForePass's Java build
  resolved, for Maven or for Gradle.
  They include the dependencies of a dependency, the versions that a BOM
  manages, and the dependencies in each scope, such as `provided` and `test`.
  The scan mounts the build's own folder, read-only.
- The jar, war, ear, and aar files in your repository, such as a jar in a
  `lib` folder, or the Maven wrapper's jar. ForePass copies each one for the
  scan. A file over 256 MB is not checked.

Dependency-Check also looks inside a war or a jar, and reads each jar it finds
there.

The Java build needs its own grant, `maven = "resolve"` for Maven, or
`gradle = "resolve"` for Gradle. See [The Java build](java-build.md). Without
it, no dependency of that build is checked, and each of its build files counts
as not checked. A module that did not compile is named in the summary, and its
earlier findings count as not checked, not as fixed. So is a `pom.xml` that no
Maven build of ForePass read, and so is a jar that Dependency-Check could not
read.

## What it reports

ForePass reports one finding for each vulnerability of each jar. A jar that the
Java build resolved gives its finding at the build file of each module whose
classpath holds the jar. That is the module's `pom.xml`, `build.gradle`, or
`build.gradle.kts`. A jar of your repository gives its finding at the jar.

```text
app/pom.xml:5: org.yaml:snakeyaml 1.28 has a known vulnerability,
CVE-2022-1471, of CVSS score 9.8. SnakeYaml's Constructor() class does not
restrict types which can be instantiated. Fixed in 2.0. Dependency-Check
matched the jar to the NVD product snakeyaml_project:snakeyaml, with highest
confidence. The Java build resolved this version, so it may come through
another dependency.
```

| Field | Meaning |
|---|---|
| Rule | `dependency-check.vulnerable-dependency` |
| Level | Error for a CVE in the CISA catalog of known exploited vulnerabilities. Otherwise warning, by default. The setting below can make a CVSS score of 7.0 or more an error too |
| Line | The first line of the `pom.xml` that names the artifact, when ForePass finds it |
| Message | The CVE, the score, the NVD description, and the versions that fix it. It says when CISA lists the CVE as exploited. It names the NVD product that Dependency-Check matched, with its confidence, and a Maven scope other than `compile` |

Most findings of Dependency-Check are warnings by default, because its matches
are noisy. When osv-scanner reports the same CVE, its finding gives the row its
level. To make a CVSS score of 7.0 or more an error, as for osv-scanner, set:

```toml
dependency_check_level = "score"
```

The default is `"kev"`. The score is the highest of the CVSS version 2, 3, and
4 scores.

The fingerprint is the package, the version, and the CVE. So a finding is the
same across runs, and it is fixed when you upgrade the package.

### When both tools report it

Sometimes osv-scanner and Dependency-Check report the same CVE of the same
package version, at the same line. Then the report shows one row that names
both tools. A
CVE that only one tool reports keeps its own row. An accepted risk of one tool's
finding also covers the other tool's finding of the same CVE, and no other.

### Noise

Dependency-Check matches a jar to an NVD product by the evidence in the jar,
such as its name and its manifest. The NVD often names one product for a whole
family of jars. Then each jar of the family gets each CVE of the product. For
example, each Spring Framework jar, such as `spring-core` and `spring-jcl`,
gets each CVE of the product `vmware:spring_framework`. The CVE may concern
only one module, such as `spring-webmvc`. In the same way, `log4j-api` gets
the CVEs of other Log4j modules, such as the Log4j 1 bridge, besides its own.

So expect more findings from Dependency-Check than from osv-scanner, and more
false positives. The message names the matched product and its confidence, so
you can judge each match. To accept a false positive, add it to the register of
[Accepted risks](accepted-risks.md), with a reason and a review date.

The project's own list of false positives removes the matches that the project
knows to be wrong. Each refresh fetches the list, and the scan reads the copy.
Dependency-Check removes these matches without a record, so the report cannot
count them.

## Your suppression and hints files

Dependency-Check reads a suppression file, an XML file that hides findings. It
also reads a hints file, an XML file that adds evidence to a jar, or takes
evidence away. ForePass finds each one by its XML namespace, whatever its name.

| File | What ForePass does |
|---|---|
| A suppression file | ForePass does not apply it, because it only hides findings. The file is a note in category 12 |
| A hints file | ForePass applies its `add` entries, which help Dependency-Check find a jar that it would miss. It drops its `remove` entries, which can hide a finding. A file with `remove` entries is a note in category 12, and the summary names it |

A hints file with a document type declaration is not read, because a hints
file needs none. See [Configuration](configuration.md) for how ForePass treats
the settings files of the other tools.

## What it does not check

- A CVE that the NVD has not analyzed yet. Such a record, with the status
  "Awaiting Analysis", names no product, so Dependency-Check cannot match it to
  a jar. osv-scanner reads other advisory data, so it often reports such a CVE.
  This is one reason that ForePass runs both tools.
- The dependencies of a Gradle project that ForePass's own Gradle build could
  not configure, or that no grant lets it build. The jar files in your
  repository are still checked. See [The Java build](java-build.md).
- Some dependencies of a Gradle project whose classpaths Gradle could not all
  resolve. The summary names the project, and its earlier findings count as
  not checked, not as fixed.
- The JavaScript, Python, .NET, Go, and Ruby files that Dependency-Check can
  also read. ForePass gives it jar files only. osv-scanner reads the lock files
  of those ecosystems.
- The analyzers that need the network during the scan. ForePass disables the
  Central analyzer, which looks each jar's SHA-1 up on Maven Central, so no
  data of your project leaves your machine. Dependency-Check's documentation
  warns that this can cause false negatives. ForePass also disables the OSS
  Index, RetireJS, npm audit, Yarn audit, and pnpm audit analyzers.

## The image

Dependency-Check runs from a self-built image,
`forepass/dependency-check:13.1.0`. It holds the release zip from the project's
GitHub release `v13.1.0`, on the Temurin 21 base image that ForePass uses for
its Java tools. The build checks the zip's SHA-256. The zip's GPG signature was
also checked. Jeremy Long, who created the project, signed it with the key that
signs the project's artifacts on Maven Central. The image disables the usage
report that Dependency-Check sends at each scan.

Build it with:

```bash
./containers/dependency-check/build.sh
```

`./build.sh images` builds it with the other self-built images.

## Run it

```bash
forepass code <FOLDER>
```

With the grant in `<FOLDER>/forepass.toml`, the run downloads or refreshes the
NVD data, then scans. The summary row of Dependency-Check says how many jars it
read, how many vulnerable versions it found, and what it could not check.

The NVD asks each product that uses its API to show this notice:

> This product uses the NVD API but is not endorsed or certified by the NVD.
