<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: c902f699-9d98-44d4-8aca-56e8ddbc85e6
Created: 2026
-->

<!-- AGENT: User documentation for the Maven build check. -->

# Maven build files

ForePass reads your Maven files as text and reports build settings that let a
build change, or let someone change what it downloads. It runs no Maven, no
build, and no network call.

| Rule | What it finds | Level | Category |
|---|---|---|---|
| `maven-build.unpinned-version` | A version range, `LATEST`, `RELEASE`, or a `-SNAPSHOT` of an artifact that you do not build | Warning | 2, row T02-02 |
| `maven-build.plugin-without-version` | A build plugin that no pom of its parent chain gives a version | Warning | 2, row T02-02 |
| `maven-build.plain-http` | A repository, mirror, deploy target, or wrapper download over `http://` | Warning | 2, row T02-21 |
| `maven-build.tls-check-off` | A Maven property that disables TLS certificate checks | Warning | 2, row T02-21 |
| `maven-build.checksums-ignored` | A repository with `checksumPolicy` set to `ignore` | Warning | 2, row T02-13 |
| `maven-build.wrapper-without-checksum` | A Maven wrapper with no `distributionSha256Sum` | Note | 2, row T02-13 |
| `maven-build.build-extension` | A build extension | Note | 2, row T02-22 |

The check reads:

- each `pom.xml`, with its parent chain inside your repository and its
  properties
- each XML file with "settings" in its name whose root is `<settings>`, such
  as `.mvn/ci-settings.xml`
- `.mvn/extensions.xml` and `.mvn/wrapper/maven-wrapper.properties`
- for the TLS rule, `.mvn/maven.config`, `.mvn/jvm.config`, and your scripts,
  CI files, Dockerfiles, and other configuration files

It skips the files under `src/test` and `src/it`. Maven's standard directory
layout keeps test fixtures and integration test projects there. When a build
runs those projects, such as with `maven-invoker-plugin`, set
`maven_test_fixtures = true` to read them too. See
[Configuration](configuration.md#settings).

## Versions that move

| Version | Result |
|---|---|
| `1.4.2` | Not reported |
| `[1.4.2]` | Not reported. Maven reads it as one exact version |
| `[1.0,2.0)`, `(,2.0]`, `[1.*]` | Reported. Each build can resolve a different version |
| `LATEST`, `RELEASE` | Reported. Maven has deprecated both |
| `2.0-SNAPSHOT` | Reported, unless your repository builds the artifact |
| `2.0-20260101.120000-3` | Not reported. A timestamped snapshot names one build |

The rule reads dependencies, managed dependencies, the parent, plugins, plugin
dependencies, and extensions, in the pom and in each of its profiles. It
resolves `${...}` properties through the parent chain. A version that it cannot
resolve is omitted.

A `-SNAPSHOT` of a module of your own repository is normal during
development, so the rule omits it. It knows your modules by the groupId
and artifactId of each `pom.xml`.

## Plugins without a version

The rule follows Maven's own check. A plugin in `<build><plugins>` needs a
version from some pom of its parent chain, in `<plugins>` or in
`<pluginManagement>`. Without one, Maven picks a version for each build and
warns:

```text
[WARNING] 'build.plugins.plugin.version' for org.x:tool-plugin is missing.
```

When a parent comes from a repository, such as `spring-boot-starter-parent`,
that parent may manage the version, and ForePass cannot see it. The rule then
skips the pom, and the runner's note in `summary.md` counts the poms it
skipped.

Maven checks the build after it adds the active profiles. ForePass cannot tell which profiles are active, so a version in any profile of the chain counts. ForePass also checks the plugins of a profile with `<activeByDefault>true</activeByDefault>`. A plugin in another profile is not checked.

## Plain HTTP

Over plain HTTP, anyone on the network path can change what the build
downloads, or read what a deploy sends. Maven 3.8.1 and later block a
repository over HTTP with a mirror named `maven-default-http-blocker`. An older
Maven, or a settings file that turns that mirror off, allows it again.

The rule reports `http://` URLs in:

- `<repositories>`, `<pluginRepositories>`, and `<distributionManagement>` of
  a pom or a profile
- the mirrors and profile repositories of a settings file
- `distributionUrl` and `wrapperUrl` of the Maven wrapper

It also reports a settings file that redefines `maven-default-http-blocker`
so that it no longer blocks `external:http:*`. Maven merges the mirrors of its settings files by id. So a mirror with that id replaces Maven's own blocker, whether it sets `<blocked>false</blocked>` or blocks some other pattern. `localhost` and `127.0.0.1` are exempt, as in
Maven. A mirror with `<blocked>true</blocked>` downloads nothing, so it is
exempt too.

## TLS checks disabled

These properties make Maven accept any certificate:

| Property | Where Maven reads it |
|---|---|
| `aether.connector.https.securityMode=insecure` | Maven 3.9 and its resolver 1.9 |
| `aether.transport.https.securityMode=insecure` | Maven 3.10 and later, with resolver 2 |
| `maven.wagon.http.ssl.insecure=true` | The Wagon transport, as a system property |
| `maven.wagon.http.ssl.allowall=true` | The Wagon transport, as a system property |
| `maven.wagon.http.ssl.ignore.validity.dates=true` | The Wagon transport, as a system property |

The resolver's property may end in a repository id. Maven reads it from `-D`
options, `.mvn/maven.config`, and the properties of a settings profile. Wagon
reads its switches as system properties, which only `-D` options set, in a
command, `.mvn/maven.config`, or `.mvn/jvm.config`. So in a settings file the
rule reports only the resolver's property.

A pom's own `<properties>` reach neither the resolver nor a system property,
so the rule does not read poms. A pom that passes one of these to a plugin,
such as to the system properties of its tests, configures only that plugin.

## Checksums

Maven checks the checksum of each download, and warns when it does not match.
`checksumPolicy` set to `ignore` drops that warning, so a corrupt or altered
download goes unnoticed. Use `fail`.

The Maven wrapper downloads Maven itself. With `distributionSha256Sum`, it
checks the download. Without it, it runs what the server sends. This is a note,
because `mvn wrapper:wrapper` writes the checksum only when you pass
`-DdistributionSha256Sum=...`, so most wrappers have none.

## Build extensions

A build extension loads into Maven itself, before your build's plugins, and
can change how Maven resolves and downloads artifacts. The rule notes each
one:

- `<build><extensions><extension>` in a pom
- a plugin with `<extensions>true</extensions>`, once for each pom
- each `<extension>` of `.mvn/extensions.xml`, a core extension

Keep an extension only when the build needs it, from a source you trust, at an
exact version.

## Comments

An XML comment holds a [ForePass comment](configuration.md#the-forepass-comment).
In an XML file, the words after the rule are its reason:

```xml
<!-- forepass:ignore maven-build.unpinned-version the vendor publishes only ranges -->
<dependency><groupId>org.x</groupId><artifactId>lib</artifactId><version>[1.0,2.0)</version></dependency>
```

## What it does not check

- Dependencies with known vulnerabilities. See
  [osv-scanner](dependencies-osv-scanner.md) and
  [Dependency-Check](dependencies-dependency-check.md).
- A parent or a BOM from a repository. Its versions and plugin versions are
  out of sight.
- Maven's user and global settings, outside your repository
- A Keycloak version behind its release. See
  [Keycloak versions](keycloak-version.md).

## Run it

```bash
forepass code <FOLDER>
```
