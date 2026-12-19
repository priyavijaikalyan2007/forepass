<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: aba9bffa-0b40-45ab-adc3-e08d2b32d455
Created: 2026
-->

<!-- AGENT: User documentation for the Keycloak version check and its release data. -->

# Keycloak versions

Keycloak fixes its own flaws in patch releases of its latest minor line. The
advisory data that dependency scanners read lists few of those fixes for
Keycloak's Maven packages. Keycloak 26.8.3, for one, lists 37 security fixes
with 40 CVE ids, and the OSV data lists none of them for
`org.keycloak:keycloak-services`. So ForePass compares the target's Keycloak
version with release data that it carries. The check runs inside ForePass,
and it reads nothing over the network.

| Rule | What it finds | Level | Category |
|---|---|---|---|
| `keycloak-version.behind` | A Keycloak version behind the latest release of its line, or on a line that Keycloak no longer supports | Warning | 2, row T02-19 |
| `keycloak-version.provider-mismatch` | A provider built against a Keycloak version other than the one that the base image runs | Warning | 19, row T19-04 |

## Where it reads the version

**In a `pom.xml`.** The check reads the version of each Keycloak artifact that
the server ships, such as `keycloak-server-spi` or `keycloak-services`. It
also reads `keycloak-spi-bom`, `keycloak-bom-parent`, and `keycloak-parent`,
which Keycloak versions with the server. It follows a `${property}` through
the pom and its parent poms in the target, and the nearest pom wins, as in
Maven. The finding lands on the line that holds the version, such as the
property in a parent pom. The admin client is not read, because Keycloak
releases its client libraries with versions of their own.

**In a Dockerfile.** The check reads the tag of each `FROM` line that names an
official image: `quay.io/keycloak/keycloak` or `keycloak/keycloak` on Docker
Hub. It reads these tags:

| Tag | Read as |
|---|---|
| `26.8.3` | Version 26.8.3 |
| `26.8.3-0`, an image rebuild | Version 26.8.3 |
| `26.8`, which moves to the line's latest patch | The 26.8 line |
| `latest`, `nightly`, or no tag | Not read |

It resolves an `ARG` default above the first `FROM`, such as
`FROM quay.io/keycloak/keycloak:${KC_VERSION}`. It reads each stage. A digest
after the tag does not change the version.

## When a version is behind

Keycloak's `RELEASES.md` says that the latest minor release receives patch
releases, and that the previous minor release is no longer supported when a
new one ships. After a new major release, the last minor line of the previous
major receives six months of patch releases.

| Version | Result |
|---|---|
| The latest release of a supported line | No finding |
| An earlier release of a supported line | Behind the line's latest release |
| Any release of a line that Keycloak no longer supports | On an unsupported line, even its last release |
| A line tag of a supported line | No finding |
| A line tag of an unsupported line | On an unsupported line |

Each message gives the date of the release data. It counts the CVE ids that
the notes of later releases list and the notes of the target's release and
earlier do not. It does not say that the version is affected by them, because
the release notes do not say which releases each flaw affects.

## When a version cannot be told

These give no finding. The runner's note in `summary.md` counts them.

- a `SNAPSHOT`, a Red Hat build such as `26.4.10.redhat-00001`, or a range
- a version newer than the release data, or one that Keycloak never released
- a `${property}` that the pom and its parent poms in the target do not define
- an image named by digest alone, or by a tag such as `latest`

A module of Keycloak's own source is not read. The check knows one by its
parent chain: it reaches `org.keycloak:keycloak-parent` or
`org.keycloak.bom:keycloak-bom-parent` as a pom of the target.

## A provider built against another version

Keycloak's guide marks some SPIs as internal: "any new release of Keycloak can
change it without prior notice." So a provider built against one Keycloak
version can fail to load in another.

The check compares the versions of the poms with the versions of the base
images. When all the poms name one version, and all the images name one other
version, each pom version is a finding. When the images name two versions,
the check cannot tell which image runs the provider, so it reports nothing.

## The release data

ForePass carries the release data in
`src/tool/forepass/runners/code_security/keycloak_releases.py`. Each entry is
a final release of `org.keycloak:keycloak-core` on Maven Central, with its
date and the CVE ids that its GitHub release notes list. A release without
GitHub release notes takes the date of its pom on Maven Central, and has no
CVE ids in the data. That does not mean that it fixed none.

When the data is over 45 days old, the runner's note says so. A newer
Keycloak release may then be missing from it.

To refresh the data, a maintainer runs this from the repository root. It reads
Maven Central and the GitHub API over HTTPS.

```bash
GITHUB_TOKEN="$(gh auth token)" python3 scripts/refresh_keycloak_releases.py
```

The token is optional. It raises GitHub's rate limit. Review the diff of the
data file, run the tests, and commit it.

## Comments

Put a [ForePass comment](configuration.md#the-forepass-comment) on the line
above the finding. In a `pom.xml`, the words after the rule are the reason:

```xml
<!-- forepass:ignore keycloak-version.behind the upgrade to 26.8 is planned for January -->
<keycloak.version>26.6.4</keycloak.version>
```

In a Dockerfile:

```dockerfile
# forepass:ignore keycloak-version.behind -- the upgrade to 26.8 is planned for January
FROM quay.io/keycloak/keycloak:26.6.4
```

## What it does not check

- The image of a Compose file, a Kubernetes manifest, or a Cloud Run service
  file
- A Gradle build file
- A Keycloak version in a Maven profile
- The Red Hat build of Keycloak, which has its own releases and support

## Run it

```bash
forepass code <FOLDER>
```
