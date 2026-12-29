<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 78442e8e-1a53-451e-a73e-f21d9a6c81e1
Created: 2026
-->

<!-- AGENT: Research step 11. The tools for Java, Maven, Keycloak, FreeMarker, Velocity, and the other files of the sample identity provider, per decision D41. It closes the survey of issue #446 once the user decides. This repository is public: keep the security posture of the user's own systems out of it. -->

# Tools for Java, Maven, Keycloak, FreeMarker, and Velocity

- Status: Draft 3, decided. The user decided each question by 23 December 2026, and each Task shipped except #458
- Date: 18 December 2026, updated on 23 December 2026
- Inputs: decision D41 of the brief, `02-languages.md`, `03-tool-survey.md`, `10-logic-tools.md`, gap G13 in `08-coverage-and-gaps.md`, and the sample identity provider that D41 names
- Issues: #445 and #446

## Summary

Decision D41 moved Java to tier 1, with Maven, Keycloak, FreeMarker, and the
other files of the sample identity provider. The user added Velocity templates
on the same day. This step finds a tool, or names the custom check, for each
kind of file and each category that applies.

1. Today ForePass reads Java files only for secrets. Opengrep runs, but its rule
   set holds one Java rule, for Android web views. A Java result of 0 shows the
   gap, not clean code.
2. The strongest Java tools read compiled code. SpotBugs with Find Security
   Bugs reads class files. Error Prone and NullAway run inside javac. Each needs
   the target's dependencies. The user chose B3 for Q12: the target's own
   build command when it names one, else ForePass's own build when allowed.
3. PMD and Opengrep read source, so they run without a build. PMD has 100 Java
   rules in its "errorprone" category and 12 in "multithreading".
4. FreeMarker needs a parse check that mirrors the application's own settings.
   Without Keycloak's HTML output format, a template that uses `?no_esc`, as
   Keycloak's own themes do, fails to parse. With it, the template parses, and
   a planted syntax error still fails.
5. KICS reads a Cloud Run service file as a Kubernetes pod. All of its results
   on the sample are Kubernetes queries. The Cloud Run checks are custom.
6. Java properties files and `META-INF/services` files have no tool. Each needs
   a custom check.
7. Keycloak 26.8.3, of 15 December 2026, lists 37 security fixes with 40 CVE
   ids. The OSV data lists none of them for `org.keycloak:keycloak-services`. So a check that the Keycloak
   version is behind the latest release carries this case.
8. The section "Categories" places each category of the taxonomy for each kind
   of file. Several cells are gaps or belong to other tracks.

## Method

On 18 December 2026, this step did the following:

- It read each candidate's repository with `gh`: the license, whether it is
  archived, the last push, and the latest releases.
- It read the latest version of each Java library from its
  `maven-metadata.xml` file on `repo1.maven.org`. The date of each version came
  from the HTTP header of its `.pom` file. The search index at
  `search.maven.org` was stale, so this step does not use it.
- It read the source of Keycloak 26.8.3 for how Keycloak sets up FreeMarker and
  formats its messages, and Keycloak's `base` and `keycloak.v2` login themes for
  their use of `?no_esc`.
- It downloaded FreeMarker 2.3.35, Velocity 2.5, Find Security Bugs 1.14.0,
  Error Prone 2.53.0, SpotBugs 4.10.5, and PMD 7.30.0. Each file matched the
  checksum that Maven Central or the GitHub release publishes.
- It parsed planted samples and the six sample templates with FreeMarker and
  Velocity on the host.
- It ran `mvn -o dependency:build-classpath` on a copy of the sample's Maven
  folder, offline, from the local Maven repository of the user's machine. That
  gave the 241 jar files of its classpath.
- It ran KICS 2.2.3, the approved image, on a copy of the sample's Cloud Run
  file, offline.
- It read Red Hat's security data and the Keycloak release notes for the
  Keycloak CVEs of December 2026, and queried the OSV data for them.

The method has four limits:

- No Java analyzer has run yet. Auto mode blocked a host run of javac with the
  downloaded Error Prone plugin, and the analyzers belong in a container. Each
  claim about these tools is "read, not run". Their noise is not measured.
- The sample has no Velocity template. The Velocity results come from planted
  samples only.
- The CVE section reads the published records. It does not test which
  releases of Keycloak each flaw affects.
- The seven-day rule applies. The section "Versions" gives the release that
  ForePass would pin today, and the date when a newer one becomes eligible.

## What the sample holds

| Kind of file | Files | Read by ForePass today |
|---|---|---|
| Java 21 source, built with Maven | Main and test files | The secret scanners. Opengrep, whose one Java rule is for Android |
| Maven `pom.xml` | One | The secret scanners |
| Keycloak extensions | An authenticator, a client registration policy, a protocol mapper, a realm resource, and token signing | As Java source |
| `META-INF/services` registrations | Several | None |
| FreeMarker login theme | `.ftl` files | None |
| Java properties files | `theme.properties` and a message bundle | The secret scanners |
| Cloud Run service file | A Knative `Service` | The secret scanners |
| Dockerfile | One, built from the Keycloak image | hadolint |
| GitHub workflows and Dependabot | Workflows and `dependabot.yml` | actionlint, for the workflows |

## Candidates

"Eligible" is the newest release that is at least seven days old today.
"Class" follows the brief's license policy. Class A means OSI-approved.

| Tool | Reads | License, class | Eligible today | Maintenance | SARIF | Needs a build |
|---|---|---|---|---|---|---|
| SpotBugs | Class files | LGPL-2.1, A | 4.10.5, 12 October 2026 | Active | Native | Yes |
| Find Security Bugs, a SpotBugs plugin | Class files | LGPL-3.0, A | 1.14.0, 20 April 2025 | Slow. Pushes continue, the last on 3 November 2026 | Native, through SpotBugs | Yes |
| Error Prone | Source, in a javac run | Apache-2.0, A | 2.53.0, 18 November 2026. 2.54.0 is eligible on 21 December, and #449 pins it | Active | Converter, from javac messages | Yes, a classpath |
| NullAway, an Error Prone plugin | Source, in a javac run | MIT, A | 0.14.4, 16 November 2026 | Active | Converter, through Error Prone | Yes, a classpath |
| PMD | Source | BSD-style, A | 7.30.0, 27 November 2026 | Active | Native | No. A classpath improves its typed rules |
| Opengrep with ForePass Java rules | Source | LGPL-2.1, A | Already locked | Active | Native | No |
| Infer | Source, in a compiler run | MIT, A | 1.3.0, 12 May 2026 | Slow. Pushes continue. Its release has no Linux build for arm64 | Native | Yes |
| FreeMarker, as a parse check | `.ftl`, `.ftlh`, `.ftlx` | Apache-2.0, A | 2.3.35, 23 August 2026, the version that Keycloak 26.8.3 uses | Active | ForePass writes it | No |
| Velocity, as a parse check | `.vm`, `.vtl` | Apache-2.0, A | 2.5, 25 November 2026 | Active | ForePass writes it | No |
| osv-scanner | `pom.xml` | Apache-2.0, A | 2.7.1, 9 November 2026. 2.8.0 is eligible on 24 December | Active | Native | No. It needs advisory data |
| OWASP Dependency-Check | Jar files. Its command line reads no `pom.xml` | Apache-2.0, A | 13.1.0, 13 December 2026, which #458 pins | Active. The project moved from `jeremylong` to `dependency-check` | Native | No. It needs the NVD data |
| PIT | Class files and tests | Apache-2.0, A | 1.30.2, 5 November 2026. 1.31.0 is eligible on 21 December | Active | Converter | Yes, and a test run |
| Jazzer | Class files | Apache-2.0, A | 0.30.0, 24 February 2026 | Slow. Pushes continue | Converter | Yes |

These candidates are out of this work:

| Tool | Why |
|---|---|
| SonarJava | Its license is the SONAR Source-Available License v1.0, not OSI-approved. It is class C, so it runs only where the user holds a license, per the brief's class C rule |
| Checker Framework | GPL-2.0 with the classpath exception, class A. It needs type annotations across the code to report much, and the sample has none |
| `opengrep-rules` | Archived, under the Commons Clause, so ForePass does not vendor it. The README of `rules/opengrep` records this |
| Checkstyle, google-java-format, sb-contrib, and the PMD categories "codestyle", "design", and "documentation" | Style and taste rules. They belong to the taste checks of category 12, in Epic #55, as j2lint did. Two Checkstyle checks find defects in properties files. The section "Java properties files" names them |

Per decision D40, tools of different origin that check the same issue each
run, and the merged view counts the issue once. SpotBugs, PMD, Error Prone, and
Opengrep overlap on some Java defects. Each runs. osv-scanner and
Dependency-Check overlap on `pom.xml`, and each runs.

## Categories

This table places each category of the taxonomy for each kind of file.
"Custom" means ForePass code or ForePass rules. "Gap" means no tool in this
step covers it. "Other track" names the track that covers it.

| Category | Java and Keycloak code | `pom.xml` | FreeMarker and Velocity | Properties and services files | Cloud Run file |
|---|---|---|---|---|---|
| 1, code security | Find Security Bugs, Opengrep with new Java and Keycloak rules, PMD "security" | Not applicable | Custom pattern checks. Row T01-27 for the Java side | The secret scanners, today | Custom, and the secret scanners today |
| 2, supply chain | Not applicable | osv-scanner (#98), Dependency-Check, custom Maven checks, the Keycloak version check | Not applicable | Not applicable | Custom: image digest. The Dockerfile has hadolint today |
| 3, AI-specific security | ForePass's Opengrep pack `forepass-ai-java` for T03-01 and T03-03 to T03-10 (#473). The sample calls no model | Not applicable | Not applicable | Not applicable | Not applicable |
| 4, concurrency | SpotBugs, PMD "multithreading", Error Prone, Infer (#459) | Not applicable | Not applicable | Not applicable | Not applicable |
| 5, contracts and interfaces | Not applicable. The sample has no API specification | Not applicable | Not applicable | Custom: a services line whose class does not implement the interface | Not applicable |
| 6, maintainability | javac deprecation warnings, row T06-09 (#434). PMD CPD for clones, already selected in step 3 | Not applicable | Not applicable | Not applicable | Not applicable |
| 7, architecture conformance | ArchUnit and jdeps for rows T07-01 to T07-03, against the section `[architecture]` (#474). Rows T07-04 to T07-06 are custom checks for every language, not Java runners | Not applicable | Not applicable | Not applicable | Not applicable |
| 8, performance | PMD "performance", SpotBugs. ForePass's Opengrep rule for an outbound call with no timeout, row T08-03 (#451) | Not applicable | Not applicable | Not applicable | Not applicable |
| 9, data handling and privacy | Opengrep, new Java rules for row T09-01, a token or personal data in a log. Find Security Bugs `CRLF_INJECTION_LOGS`. A protocol mapper that copies a session note into a token | Not applicable | Not applicable | Not applicable | Not applicable |
| 10, test quality | PIT for row T10-05. An import of a JaCoCo report. Both need a test run, and tests of Keycloak extensions often start Testcontainers | Not applicable | Not applicable | Not applicable | Not applicable |
| 11, input handling | Jazzer for row T11-01. It needs a fuzz target for each parser | Not applicable | Not applicable | Not applicable | Not applicable |
| 12, guide conformance | Checkstyle, google-java-format, and PMD's style categories, in Epic #55 | Epic #55 | Epic #55 | Epic #55 | Epic #55 |
| 13, live exposure | Other track: live | Not applicable | Not applicable | Not applicable | Custom note: public ingress. The live track probes it |
| 14, cloud posture | Not applicable | Not applicable | Not applicable | Not applicable | Custom: service account, row T14-08. Other track: cloud, for the deployed service |
| 15, identity posture | Other track: live identity checks, for the realm's settings. Row T15-07 needs a realm export | Not applicable | Not applicable | Not applicable | Custom: bootstrap admin, Keycloak settings |
| 16, resilience | ForePass's Opengrep rule for an in-memory replay guard, row T16-10 (#451). The rule for an outbound call with no timeout is in row T08-03, category 8 | Not applicable | Not applicable | Not applicable | Custom note: one instance |
| 17, data integrity | Not applicable. The sample's extensions hold no database code | Not applicable | Not applicable | Not applicable | Not applicable |
| 18, accessibility | Not applicable | Not applicable | Other track: live, with axe-core on the rendered pages, rows T18-01 to T18-07. The FreeMarker and Velocity template checks read the template text for rows T18-04 and T18-06, with #462 | Not applicable | Not applicable |
| 19, logic | SpotBugs, Error Prone, PMD "errorprone", NullAway, Keycloak checks | Custom: the Keycloak version matches the Dockerfile | The parse checks, the Velocity check, and the message key checks | Custom checks | Not applicable |

The custom checks of categories 2, 14, 15, and 19 fit existing rows of the
taxonomy, except three. The Keycloak version match, the message key checks, and
the services checks need new rows under T19-01 or a new row. The Task of each
check proposes its row. Task #457 found that three Cloud Run checks needed new
rows too: T13-15, T15-08, and T15-09. Task #452 added row T19-03 for the
services checks and row T02-18 for the scope check.

## Java code

### What each tool finds

| Category | Tools | Examples |
|---|---|---|
| 1, code security | Find Security Bugs, Opengrep, PMD "security" | 139 bug types in Find Security Bugs. Among them are `UNSAFE_HASH_EQUALS`, `UNVALIDATED_REDIRECT`, `TEMPLATE_INJECTION_FREEMARKER`, `TEMPLATE_INJECTION_VELOCITY`, `WEAK_HOSTNAME_VERIFIER`, and the XXE family |
| 4, concurrency | SpotBugs, PMD "multithreading", Error Prone, Infer | Shared state without a lock, double-checked locking, `GuardedBy` violations |
| 6, maintainability | javac `-Xlint:deprecation` in the javac run | Use of a deprecated Keycloak API, row T06-09, issue #434 |
| 19, logic | SpotBugs, Error Prone, PMD "errorprone", NullAway | Null dereference, an ignored return value, equals without hashCode, a comparison that is always true |

### The build

SpotBugs reads class files. Error Prone and NullAway run inside javac. Each one
needs the target's dependencies on its classpath. For a Keycloak extension,
most are the libraries that Keycloak uses, such as Quarkus, SmallRye, and
Netty. They come from Maven
Central, so a build needs the network once.

ForePass already has two models for code that must be built or run:

- **ForePass builds a copy.** The .NET runner restores only with the grant
  `[network] dotnet = "restore"`, then builds offline in its own image.
- **The target names its command and image.** For PL/pgSQL, the setting
  `sql_schema_command` names the target's own command, and `postgres_image`
  names the image. `containers/plpgsql_check/build.sh` adds the tool to that
  image. Decision D38 runs the command with no network, a read-only root, and
  no capabilities.

Java can take either model, or both. The user chose B3 on 18 December 2026:

| Option | How | Error Prone and NullAway | Image |
|---|---|---|---|
| B1, ForePass builds | With the grant `[network] maven = "resolve"`, ForePass resolves the dependencies of each `pom.xml` into its scratch folder. It then runs javac itself, offline, in a copy | They run in ForePass's own javac run | A JDK image that ForePass pins, after the user approves its provenance |
| B2, the target builds | The target's settings name a command, such as `mvn -o compile`, and an image. ForePass runs the command in that image, under the rules of D38. The command is a per-target setting, because it runs the target's code | SpotBugs reads the class files of any build. Error Prone and NullAway must sit inside a javac run. So ForePass runs its own javac pass after the target's build, with the build's classpath | The user's image. ForePass adds its tool jars to it, as it does for plpgsql_check |
| B3, both | The target's command when set. Else ForePass's own build when the grant is set. Else only the source tools | As B1 or B2 | Both |

In each option, the dependency download needs the network. Under B2, the
user's image can hold the dependencies already, and then the command runs
offline. A Maven build runs each plugin that the `pom.xml` names, and Maven
loads each build extension. So each build runs in a container, never on the
host, and never with the user's `~/.m2` or `settings.xml`.

Without a build, the source tools still run: PMD, Opengrep, and the file checks
of this document. SpotBugs, Error Prone, and NullAway skip, and the report
names the setting that turns them on.

NullAway needs a setting. It requires exactly one of `AnnotatedPackages` or
`OnlyNullMarked`. Its README asks the user to add `@Nullable` first, wherever a
value may be null. The sample has no nullness annotation, so its noise is
unknown until it runs. Q15 asks the user how to turn it on.

#### The build stage, #447

Task #447 built the stage on 20 December 2026. The user pinned
`eclipse-temurin:21-jdk-noble` at its 16 December digest, an exception to the
seven-day rule. The user also approved Apache Maven 3.10.3 for ForePass's own
build.
ForePass's image checks Maven by SHA-512 and requires a PGP signature by key
`88BE34F94BDB2B5357044E2E3A387D43964143E3`. That key signed 3.10.3, and it is
in the Apache Maven KEYS file.

Runs in the container settled these points:

- `dependency:go-offline` omits each annotation processor of the compiler
  plugin, because a processor path is plugin configuration, not a dependency.
  A planted project that uses AutoService failed its offline compile. It
  compiled after ForePass read the processor paths from the effective pom, and
  fetched each one with `dependency:get`.
- `go-offline` resolves with its own rules. On the Keycloak quickstarts it
  downloaded the poms of the versions that the build uses, such as
  `opentelemetry-context` 1.62.0. But it downloaded the jars of other
  versions. Maven's own
  resolution, before `dependency:resolve` runs, downloads the build's
  versions. A module that needs a sibling fails that goal, because the sibling
  is not built yet. It fails after the download of each other artifact, so the
  goal runs with `-fae`.
- `go-offline` does not try to download a sibling, so the planted reactor
  passed it.
- The Keycloak quickstarts add most modules in profiles that a property
  activates. A plain build skipped them. So ForePass activates each profile
  that adds modules, and the setting `java_build_profiles` names others.
- Maven's resolver writes lock files into the local repository even offline,
  so a read-only repository in the user's image failed. Maven's chained local
  repository, `-Dmaven.repo.local.tail`, reads that one behind a writable
  `/work/m2`.
- The user's image keeps its repository inside the image. So, after the
  command, ForePass copies each classpath entry out of the image, in the same
  container.
- A target's `.mvn/maven.config` and `.mvn/jvm.config` take effect for each
  goal. A planted `maven.config` named a settings file with `-s`, and Maven
  sent each download to that file's mirror. A planted `jvm.config` with
  `-Xmx1k` stopped the JVM. So the setting `java_build_maven_config = "drop"`
  removes them, with `.mvn/extensions.xml`, and the default keeps them.
- ForePass's own goals come from its image. The image build runs each goal
  once with strict checksums, `-C`, against Maven Central. A run reads them
  through `-Dmaven.repo.local.tail`, and with no network they resolved while
  the run's repository stayed empty.
- The copy first dropped `build`, `target`, `out`, `vendor`, `bin`, and `dist`
  at any depth, and each can be a Java package or a source folder. The copy
  now drops only caches at any depth, and each output folder beside its build
  file. A planted module with the packages `ex.build` and `ex.target`
  compiled. The .NET runner uses the same rule.
- Gradle writes classes to `build/classes/java/main`. A planted Gradle layout,
  built by the target's own command, compiled through `forepass code`.
- Some plugins download while they run. On Maven Resolver, Spotless failed to
  download its formatter, then the remote resources plugin failed to download
  a license bundle. Neither changes a class file. The setting
  `java_build_skip_plugins = true` skips the plugins that change no class
  file, by the skip property in each plugin's own descriptor.
- On 20 December 2026 the user decided two defaults. The build runs each
  plugin, as the pom says. ForePass activates the profiles that add modules.
- A module that Maven skips, because a module it depends on failed, names no
  error. The reactor summary marks it, and the stage says so.
- `-P` deactivates a pom's `activeByDefault` profiles. A planted pom whose
  default profile adds a dependency compiled with no `-P` and with
  `-P more,defaults`, and failed with `-P more`. So ForePass names each
  `activeByDefault` profile beside the profiles that add modules.
- The target's code runs with the work folder writable, so it can leave links.
  A planted command linked its log to `/etc/hosts`, and a class folder to
  `/etc`. ForePass now reads a file of the work folder only when it is no link
  and resolves inside the folder, and the run read neither.
- No run repository of the final corpus run held ForePass's pinned versions,
  dependency plugin 3.11.0 and help plugin 3.6.0. The plugin versions that some
  held, such as help plugin 3.5.2, are the ones that the targets' own poms name.
- The image checks the jars of its two pinned plugins against a SHA-256,
  beside Maven's strict check of Central's own checksum files. The SHA-1 of
  each jar matched Central's file.
- The .NET runner's copy changed with the shared rule. On Polly it gave the
  same 16 findings under the old rule and the new, with the same 23 projects
  that do not build.

Decision D38 mounts the target read only. A build writes, so each path of the
stage builds a copy in the run's scratch folder instead.

| Project | Shape | Modules compiled |
|---|---|---|
| A planted reactor | Two modules, a sibling dependency, and AutoService | 2 of 2, by each path |
| keycloak-restrict-client-auth | One Keycloak extension | 1 of 1 |
| spring-petclinic | One Spring Boot module | 1 of 1 |
| keycloak-quickstarts | Five reactor roots and four module profiles | 14 of 17. The other 3 download Node.js while they build. One root names a parent pom that no repository holds, so Maven could not read it, and its modules are not counted |
| scoold | One Spring Boot module | 1 of 1 |
| commons-lang | One module | 1 of 1 |
| maven-resolver | 28 modules | 0 of 28 by default, since Spotless downloads its formatter. 24 of 28 with `java_build_skip_plugins = true`. One unpacks sibling jars, which needs a packaged jar, and three depend on it |

#### The Gradle build, #467

Task #467 added a Gradle path to ForePass's own build on 24 December 2026. The
user made three choices that day. The grant is its own, `[network] gradle =
"resolve"`, because Gradle runs the target's build scripts with the network.
The build runs the exact release that the target's wrapper names. Each
toolchain compiles on the image's JDK 21, for the release that it asks for.

The wrapper never runs. ForePass downloads the release from
services.gradle.org, and each run checks Gradle's SHA-256 and its PGP
signature. These facts came out of the spikes:

- Gradle signs each release with a key that gradle.org/keys lists. The
  current primary key is `EA96F38569C044AAEF7FCF732887F479B0B9771A`, created
  on 14 August 2026, with signing subkey `51FBF517CE6D6B80`. Gradle 9.9.4 and
  8.14.9 carry its signature, dated 10 December 2026.
- Older releases, such as 8.6 and 9.5.1, carry only a signature of the
  previous key, `1BD97A6A154E7810EE0BC832E2F38302C8075E3D`. Gradle revoked it
  on 8 August 2026 as superseded. gpg reports such a signature with
  `REVKEYSIG` and `VALIDSIG`, and exits with 0. So ForePass reads gpg's status
  lines, and takes the previous key only for a signature before the revocation.
- The SHA-256 values of 9.9.4 and 8.14.9 on services.gradle.org match those
  of gradle.org/release-checksums, a second Gradle site.
- Gradle runs on Java 21 from 8.5 on, per its compatibility matrix. rskj's
  wrapper names 8.6. Gradle 9.9.4 could not read its build script. On 8.14.9
  its dependency verification failed. That release's default JaCoCo is 0.8.13,
  and rskj's verification file lists 0.8.11, the default of 8.6. On 8.6 it
  resolved with no failure.
- With JDK downloads off, a toolchain request for a missing JDK fails the task
  graph, so no project gets written. An init script that points each toolchain
  at JDK 21, with `--release` at the requested version, let each other project
  compile.
- A compile task can name its own compiler, such as smithy-java's
  `compileJdk25Java` for a multi-release jar. Its failure stopped 60 of 86
  modules. The init script now checks each compile task when the task graph
  is ready. A request up to Java 21 compiles on JDK 21, and a newer one skips
  the task, so 88 of 89 compiled.
- caffeine's `gradle/gradle-daemon-jvm.properties` asks for JDK 27 for Gradle
  itself, and Gradle stopped before any init script ran. The copy drops the
  file, and the summary says so. The Gradle 8.8 user guide names the file
  `gradle/daemon-jvm.properties`, and the 8.9 guide names the current one. The
  copy drops both.
- A project with a source folder and no Java file, such as smithy-java's
  `mcp-traits-example` with Smithy models only, has a `compileJava` task of
  `NO-SOURCE`. ForePass first named it as not compiled. It now skips a
  project with no Java file.
- `gradle-pitest-plugin` 1.19.0 has no `maxMutationsPerClass` property, so
  ForePass reads the other parameters that the PIT stage knows.
- junit-framework enables Isolated Projects, which needs the configuration
  cache, so `--no-configuration-cache` stopped the build. The init scripts read
  across projects, so the build turns Isolated Projects off by its property.
- The export file of a project first named a sibling's jar, which `classes`
  does not build. The export now names that sibling's class and resource
  folders, for the tests mode.
- Reading a sibling's jar files still failed on Spring Web Services. Gradle
  said that `testFixturesJar` of `spring-ws-core` had no `archiveFile`, so
  four test classpaths were lost with no note. The export now reads siblings
  from the resolution graph, and maps each to a source set by the capability
  of its variant. Then each classpath resolved.
- A module with `module-info.java` failed in the Error Prone pass with "module
  not found", because the record put each jar on the class path. The record
  now puts each module on the module path, by the rule that Gradle uses.

| Project | Gradle | Modules compiled |
|---|---|---|
| A planted build | 9.9.4 | 2 of 4. One asks for Java 25, and one has a type error |
| Spring Web Services | 9.9.3 | 5 of 5 |
| rskj | 8.6 | 1 of 1 |
| smithy-java | 9.5.1 | 88 of 89. One asks for Java 25. ForePass skipped one other compile task for Java 25, of a multi-release jar |
| junit-framework | 9.9.4 | 2 of 20. A `jar` task runs `git` for its manifest, and the image has no `git` program |
| caffeine | 9.9.4 | None. Its build logic needs a JVM of 25 or later |

On Spring Web Services, `forepass code` ran each Java tool on the five
modules, on 24 December 2026. SpotBugs gave 286 findings, 58 of them warnings.
Error Prone gave 206, PMD 185, and Infer 18. osv-scanner gave 15 and
Dependency-Check 9, each at the module's `build.gradle`. An earlier run gave
Dependency-Check 8 and PMD 177, before the four lost test classpaths resolved.
`forepass mutate` on a planted Gradle build killed its mutant.

#### Java 25 and git, #476 and #475

On 24 December 2026 the user chose to add Temurin 25 for #476, and a repository
of one commit for #475. The user approved the official image
`eclipse-temurin:25-jdk-noble` at index digest
`sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1`. It
is Temurin 25.0.5.1+2, built on 16 December 2026. The user also approved
Ubuntu's `git` package 1:2.43.0-1ubuntu7.5, published on 1 December 2026.

The user first asked why ForePass cannot switch containers by JDK. A tool that
reads one module at a time could. A Gradle build cannot, because it compiles
all its projects in one process. smithy-java has 89 projects in one build, and
one of them asks for Java 25. So the user chose that each Java image holds both
JDKs. These facts came out of the work:

- Gradle's compatibility matrix, read on 24 December 2026, lists Java 25 for
  toolchains and for running Gradle from 9.1.0 on. It lists Java 26 from 9.4.0
  and Java 27 from 9.8.0. So ForePass uses JDK 25 only with Gradle 9.1.0 and
  later. rskj's Gradle 8.6 stays on JDK 21.
- The javac of JDK 25 still compiles for release 8, with a warning that the
  value is obsolete. It refuses release 7.
- caffeine's daemon JVM file asks for JDK 27. Its build logic compiles for
  Java 25, so the classes load only in a Gradle that runs on JDK 25 or later.
- caffeine compiles for release 21 with javac 27. Its build logic sets the
  compiler to the larger of the Java version and 27. Two code generators, of
  type `JavaExec`, also ask for a JVM of 27. ForePass runs each on JDK 25 for
  the release that it sets, and names them.
- junit-framework's `jar` tasks run `git` for the revision of each manifest.
  With the repository of one commit, they ran.

| Project | Gradle | Modules compiled before | Modules compiled now |
|---|---|---|---|
| caffeine | 9.9.4 | None | 4 of 4. One compiles for Java 25. Gradle ran on JDK 25 |
| junit-framework | 9.9.4 | 2 of 20 | 20 of 20. Gradle ran on JDK 25 |
| smithy-java | 9.5.1 | 88 of 89 | 89 of 89. Its `writeBuildInfo` task ran `git` with no failure |
| Spring Web Services | 9.9.3 | 5 of 5 | 5 of 5 |
| rskj | 8.6 | 1 of 1 | 1 of 1, on JDK 21 only |

A planted Maven target had a module of Java 17 and one of Java 25, which
uses `import module java.base;`. The build compiled both. Error Prone, Infer,
and SpotBugs each reported a finding in the Java 25 file. PIT made 8 mutants
in the Java 25 module and killed 3. A copy of the Jazzer sample with a Java 25
toolchain ran its 5 fuzz tests on JDK 25. They found the same 5 failures as the
Java 17 copy.

The same Jazzer test showed a defect, #477. Its `forepass.toml` had
`fuzz_minutes` below the `[network]` header. So TOML read it as a key of the
network table, and ForePass ignored it with no word. A name in that table that
is not a grant is now an error.

#### The test VM, #466

On 26 December 2026 the user chose a Lima VM of its own for tests that start
containers, `forepass-tests`. It follows the design of the research 07 lab VM. A new
command, `forepass init`, creates it. The grant `[network] testcontainers =
"pull"` lets it download the images that the target's tests name.

A spike on a throwaway VM found that the lab design does not carry over as it
is. A Testcontainers test needs the socket of the VM's container engine. With
root Docker, that socket is root on the VM, so firewall rules inside the VM do
not hold. A privileged container with the VM's network, started through the
socket, gave these results:

| Target | Root Docker | Rootless Podman as the user `tester` |
|---|---|---|
| The host's loopback: Postgres, Redis, OrbStack | Closed | Closed |
| The host's files, and the user's Docker engine | None | None |
| A web server on the host's LAN address | Open | Closed |
| The LAN gateway's web page | Open | Closed |
| The internet | Open | Closed |
| The VM's own loopback | Open | Open, through `tester` only. The next rules close it but for the mirrors |

The user then chose rootless Podman, Ubuntu's package 4.9.3. These facts came
out of the spike:

- A first rule matched only the uid of `tester`. A container that names its
  own user, such as `--user 1234`, runs as a uid of `tester`'s subuid range,
  from 100000 up. Through that uid, a host-network container reached the LAN
  gateway's web page, a LAN service, and the internet. It also resolved names
  through the VM's resolver on 127.0.0.53.
- The spike's rules matched each uid from 1000 up, which holds `tester` and
  its whole subuid range. Such a uid reaches only the VM's loopback, and there
  neither sshd nor the resolver. System users below 1000, such as root and the
  mirrors' user, keep the network. The build narrowed the rules to `tester`'s
  uid 2000 and its range 200000 to 265535, since Lima's own user takes the
  host's uid.
- Each probe ran against temporary listeners on the host's loopback and on its
  LAN address. A control from the VM's own user reached the LAN listener, so a
  closed result means a block. Three containers ran the probe: a privileged one
  as root, a host-network one as uid 1234, and one on the default network.
  Each found every target closed: the host's loopback, the LAN, the internet,
  DNS, and the VM's sshd.
- Squid first gave the downloads. CONNECT is opaque, so with a token of its own,
  test code could upload to a registry. The user chose read-only mirrors
  instead, from Ubuntu's `docker-registry` 2.8.2. One mirror runs for each
  registry the user chose: Docker Hub, GitHub's registry, and Quay.
- Each mirror is a pull-through cache on the VM's loopback. Pulls of
  `postgres:16-alpine`, `ghcr.io/containerd/busybox:1.36`, and
  `quay.io/prometheus/busybox:latest` worked. A blob upload and a manifest
  write each got `405 UNSUPPORTED` from all three mirrors.
- A test still chooses which images it pulls, and a registry can show the
  owner of an image its pulls. So a test could signal a little data through
  the tags that it pulls.
- Podman's setting `http_proxy = false` keeps the host's proxy settings out of
  each container.
- A planted Testcontainers 1.21.3 test with `postgres:16-alpine` passed. The
  test JVM ran in a container with the host network and Podman's socket.
  Testcontainers took `DOCKER_HOST` for that socket,
  `TESTCONTAINERS_RYUK_DISABLED=true`, and
  `TESTCONTAINERS_HOST_OVERRIDE=localhost`.
- A copy made with the macOS `tar` holds AppleDouble files, such as
  `._postgresql-42.7.4.jar`, which javac cannot read. The copy needs
  `COPYFILE_DISABLE=1` and `--no-xattrs`.
- The real PIT image ran on the planted project in the VM in 7 seconds. The
  Testcontainers test ran, and PIT killed its one mutant. With Podman's
  `--userns=keep-id` and `--user 1000:1000`, the container's user is
  `tester`, so PIT could write its report to a folder of `tester`. No
  container stayed after the run.
- A reset removes `tester` with each process, file, image, and user unit, and
  makes it again from root-owned settings. It took 2 seconds, and a reload of
  the PIT image took 6 seconds more.
- A planted poison, run as `tester`, retagged a busybox image as
  `postgres:16-alpine`, left a process, and enabled a user unit. After the
  reset, no process, unit, or image stayed. A pull of `postgres:16-alpine`
  gave the digest of the first pull, not the one of busybox. The mirrors keep
  their cache as their own user, so a test cannot change it.

The build, `forepass init` and the setting `test_vm`, found more:

- systemd-resolved answers any user on its socket and on the system bus. The
  VM disables it, and a fixed `resolv.conf` names Lima's DNS server, which
  only system users reach. snapd, PackageKit, fwupd, ModemManager, UDisks,
  and lxd-installer each answer an ordinary user too, so the VM removes them.
- With no systemd session for `tester`, Podman's journal log gave
  Testcontainers no log, and its wait for Postgres timed out. Podman's
  `k8s-file` log fixed it.
- After a VM restart, no rule was set and no process of `tester` ran. The
  helper sets the rules at the start of each run, before `tester` exists.
- From a new VM with an empty mirror, a Testcontainers test pulled
  `postgres:16-alpine` through Podman's socket and passed. PIT killed its
  mutant, and the summary named the image's digest. Without the grant, no
  mirror listened, and the pull failed after Testcontainers' retries, in
  about 7 minutes.
- `forepass init --replace` took 78 seconds with Lima's cached Ubuntu image,
  and its probe found 28 routes closed. A run of `forepass mutate` on a
  stopped VM took 68 seconds, and the VM was stopped again after it.
- A mutant that loops forever timed out. While PIT ran, a second Postgres
  container stayed from the stopped test, and the helper removed it after the
  module. A module past its time limit ended in the VM, and the note said so.
  After each run, the VM held no user `tester`, no process of its uids, and no
  job.
- A review found more. Two containers on a network of their own could not find
  each other by name, since the VM's CNI backend had no DNS plugin. The user
  chose netavark and aardvark-dns. netavark starts aardvark-dns through
  `systemd-run --user`, so the helper starts `tester`'s systemd user manager
  for each job. Then a Testcontainers test reached its peer as `db`, and a
  name outside the network did not resolve.
- A poison test planted a file in `/var/crash` and a file deep in `/var/tmp`.
  It also made three System V IPC objects and a running container of
  `tester`. Each was gone after the reset. The reset now sweeps the whole disk for `tester`'s uids.
- A unit that the helper installs sets the firewall at boot. After a restart,
  the rules were in place before any run.
- The summary first named each image of `tester`'s own store, which a test can
  write. It now names an image only when a mirror's cache holds that digest for
  that repository.
- On public code, `forepass mutate --module modules/postgresql` ran on
  Testcontainers 2.0.5, a Gradle build of 65 modules, in 12 minutes. Its tests
  pulled 6 images through the mirrors. The first run skipped 8 failing tests.
  Seven failed because ForePass's Gradle build left each module's own resource
  folders off its classpath, so a test's SQL script was missing. After that fix,
  one test failed: `postgis/postgis:16-3.4-alpine` has no arm64 build, and the
  VM has no emulation. PIT made 73 mutants and killed 25.
- The resource fix puts each Gradle module's resource folders on the classpath
  that every Java tool reads. `forepass code` on caffeine, whose resources hold
  service files, gave the same summaries and the same 1881 findings before and
  after it. The Gradle, PIT, and Jazzer image tests passed.
- The same build reported a failed `:testcontainers-spock:compileGroovy`. Two
  causes followed each other. First, the download step missed the Groovy
  compiler classpath, which Gradle works out outside each configuration (#480).
  Then Groovy 4.0.4 could not read JDK 21's classes, since the module asks for
  a Java 17 toolchain (#484). The build image now holds JDK 17, and the build
  compiles 65 of 65 modules with no failed task.

#### The interface check, #452

The services check reads class files once the build stage compiles a module.
ForePass reads the header of each class file in-process. Section 4.1 of the
Java Virtual Machine Specification gives the layout. The header holds the
constant pool, the class, its superclass, and its interfaces. A class of the Java platform cannot implement
a Keycloak interface, so the walk needs none of the platform's classes. A
supertype in no jar of the classpath leaves the line unchecked.

A review found that a missing class needs a complete index. A user build may
write no classpath file, a jar may not read, and Kotlin classes may be in
another folder. So the check reports a missing class only when the module's
classpath is known, each root read, and the package holds no other JVM
language. It reads a line against the nearest module that holds the services
file, and skips the line when that module did not compile. A class that only
the build holds, such as a generated one, is read from its class file, in
place of the source check's warning.

A planted extension, built against Keycloak 26.8.3's jars, had four lines in
one services file. The check reported the class that implements nothing as
`provider-not-subtype`, and the class that no jar holds as
`missing-provider-class`. It passed the correct factory and a factory from
`keycloak-services`.

| Target | Services lines | Checked against class files | New findings |
|---|---|---|---|
| keycloak-restrict-client-auth | 9, of which 6 name a Keycloak service | 6 | 0 |
| keycloak-quickstarts | 14 | 14 | 0 |

The examples gave no false positive.

### Keycloak checks

Keycloak is a framework, as ASP.NET is for C#. No tool found here has rules for
Keycloak's extension points. ForePass would write them as Opengrep rules and
file checks:

| Proposed check | Category | Why |
|---|---|---|
| A realm resource that serves a request with no check of who sent it | 1 | A custom endpoint is public unless it checks |
| A one-time token remembered in a field or a static map, not in Keycloak's `SingleUseObjectProvider` | 1, 16 | A field forgets on restart and differs between instances |
| A redirect address built from a setting by string concatenation, with no check of the host | 1 | An open redirect, or tokens sent to the wrong host |
| A token parsed with no signature check | 1 | A forged token passes |
| A custom authenticator that sets or clears the user of the flow, with `setUser`, `clearUser`, or `setAuthenticatedUser` | 1, 19 | Keycloak's fix for CVE-2026-114461 makes `setAuthenticatedUser` throw when the user changes, and deprecates `clearUser`. Such an extension is unsafe on an older Keycloak and fails on a newer one |
| A protocol mapper that copies a session note or an upstream token into a token claim | 1, 9 | CVE-2026-105302 was this flaw in Keycloak's own User Session Note mapper |
| A provider factory with no line in `META-INF/services`, or a line with no class | 19 | Keycloak finds factories with Java's `ServiceLoader`, in `DefaultProviderLoader`, so an unlisted factory never loads |
| Two provider factories with the same `getId()` value | 19 | One hides the other |
| A Keycloak dependency not in the `provided` scope, so a jar that bundles its dependencies carries Keycloak's own classes | 2 | The copy can clash with the server's classes |
| Use of a deprecated Keycloak API | 6 | Found in the javac run |

A string compare of a security value is already covered. Find Security Bugs
reports `UNSAFE_HASH_EQUALS` for `String.equals` and `Arrays.equals` on a hash.

### PMD, with Task #450

Task #450 runs PMD 7.30.0 on 21 December 2026, in the image
`forepass/pmd:7.30.0`. The image checks PMD's release zip by SHA-256 and by a
PGP signature. The signer is the signing subkey of the PMD Release Signing Key,
whose fingerprints PMD's page "Signed releases" lists.

The five categories of Q14 hold 199 rules in PMD's files. Eight are
deprecated, so 191 are active. The "errorprone" file has 100 entries: 99 rules
and one reference to a rule of another category. The earlier count of 100 came
from these entries.

All 191 rules ran on eight public Java projects: three Keycloak extensions
and five other Java projects. They gave 4,825 findings in main code and 17,088
in tests. The largest counts came from style and test rules,
such as `UnitTestContainsTooManyAsserts` and `AvoidLiteralsInIfCondition`.

ForePass picked each rule whose defect a taxonomy row holds. Then a sample of
each rule's findings on public code was read:

| Rule | Sampled findings | Result |
|---|---|---|
| `CompareObjectsWithEquals` | Three `==` comparisons in Maven Resolver | Each was a deliberate identity check. Off |
| `ConstructorCallsOverridableMethod` | Three calls in Spring Web Services | Each was a framework template design. Off |
| `UseEqualsToCompareStrings` | Three in Commons Lang | Each was a commented identity check. Off |
| `AvoidBranchingStatementAsLastInLoop` | Three loops | Each `return` or `break` was intended. Off |
| `UnusedReturnValue` | Two calls | Each was a call for its side effect, with a comment. Off |
| `SingletonClassReturningNewInstance` | Two `getInstance` methods | Each was a factory method. Off |
| `WrongTestAnnotation` | JUnit 4 tests in the Keycloak quickstarts | It reports each annotation outside its configured frameworks, which default to JUnit Jupiter. Off |
| `DetachedTestCase`, `UnitTestShouldUseTestAnnotation` | A helper method and an empty method | They guess a test from a name. Off |
| `UnitTestShouldIncludeAssert` | Nine tests | Many asserted in a helper, or checked that nothing throws. Off |
| `EmptyCatchBlock` | Three catches | Each held a comment that explains it. On, with `allowCommentedBlocks` |
| `CloseResource` | Three resources | One was a real leak of a `FileOutputStream` in the quickstarts. On |
| `UnusedAssignment` | Two assignments in keycloak-orgs | Both true. One assigns a parameter, which has no effect. On |
| `UseLocaleWithCaseConversions` | Three in keycloak-orgs | Each lowercases text without a locale. In a Turkish locale, an `I` becomes a dotless `ı`. On |

The user chose on 21 December 2026 to run the 63 rules by default, with the
setting `pmd_extra_rules` for more. On the same eight projects, the 63 gave
144 findings in main code and 427 in tests, with no classpath. 28 of the 63 fired there. The other 35
never fired, including the nine error rules. An image test plants a true case
for each of the 35 and checks that it fires in the pinned image. Two of the
nine later became warnings, as the SpotBugs section below explains.

Two more choices came from the runs:

- `CloseResource` checks PMD's own default types, any `AutoCloseable`, and
  skips objects that a framework owns. A first version checked only
  `Closeable` and the JDBC types. The user rejected it on 21 December 2026.
  That list came from the objects seen in Keycloak code, so it misses leaks in
  other code. For example, it misses `ExecutorService`,
  `java.net.http.HttpClient`, and Maven Resolver's own `SyncContext` and
  `NamedLock`.

  The current version uses two PMD options, and each entry comes from an API's
  contract. `closeTargets` adds `shutdown` and `shutdownNow`, from the Javadoc
  of `ExecutorService`. `allowedResourceMethodPatterns` keeps PMD's list and
  adds nine Keycloak and JAX-RS methods. The sources are Keycloak 26.8.3 and
  Jakarta RESTful Web Services 3.1.0. For example, Keycloak's
  `CloseSessionFilter` closes the session of each request.

  On seven public projects with their classpaths, and Spring Web Services
  without one, PMD's default gave 403 findings. ForePass's default gave 357,
  with 83 in main code. The removed findings in the sample that was read were
  objects that Keycloak owns, server responses, and thread pools that the code
  shuts down. The real leaks stay, such as 38 Keycloak admin clients that
  tests never close.

  On 29 December 2026, #509 found that PMD matches a close target by name
  alone, for any type. So a second check now counts a shutdown for
  `ExecutorService` only, and the first one skips the pool types.

  The rule still reports objects that the code stores in a field, returns
  inside a wrapper, or takes from a collection. PMD cannot follow such an
  object. Each finding is a note by default, in category 8.
- `EqualsNull` is a warning, not an error. Commons Lang's seven findings each
  test the `equals` contract with `equals(null)` on purpose.
- Each of the error rules fires on a planted true case and not on a near
  miss, with no classpath. The image test holds the cases.

The runner skips a Java file under a `resources` folder of `src`. Maven and
Gradle copy such a file and never compile it. Maven Surefire holds 688 such
files, each a sample project of its integration tests.

With the build's classpath, the 63 rules gave the same findings on Commons
Lang. The rules that changed were test assertion rules outside the 63, such as
`UnitTestAssertionsShouldIncludeMessage`, which grew from 0 to 22,491.

The runs also found two gaps in the Java build stage of #447, which are now
fixed:

- It dropped each classpath jar that Maven read from the build image's own
  repository, such as commons-lang3. The stage now copies those jars into its
  work folder.
- The copy has no `.git` folder, so the buildnumber plugin failed in
  keycloak-orgs. The compile now gives that plugin a fallback revision, and
  skips the git-commit-id plugin. A planted project with both plugins now
  compiles. keycloak-orgs then failed in Spotless, which found no git
  repository. The setting `java_build_skip_plugins` skips it, as the user
  chose.

The suppression comment check now finds 165 `@SuppressWarnings` annotations on
the eight projects, 155 of them without a reason. Most are `"serial"` (90) and
`"unused"` (63). javac honors `"serial"` and `"fallthrough"` too, but
not `"all"`, so the finding calls each one a Java suppression. None of the eight projects has a `NOPMD` comment.

### SpotBugs, with Task #448

Task #448 runs SpotBugs 4.10.5 with Find Security Bugs 1.14.0 on 21 December
2026, in the image `forepass/spotbugs:4.10.5`. The image checks three
downloads:

- SpotBugs' archive from its GitHub release, by SHA-256. The archive has no
  signature.
- SpotBugs' jar from Maven Central, by its PGP signature. The signer is Kengo
  Toda's key `D878D4A823EAE731B729D1A8D2151178A123C97F`. The archive's jar must
  be this jar.
- Find Security Bugs' jar from Maven Central, by SHA-256 and PGP signature.
  The signer is Philippe Arteau's key `CFC10B69382CBCF5387E51484ECE492B63E38ACF`.

Kengo Toda's own page uses his key to sign his security.txt. The Find Security
Bugs key expired in 2018, and gpg reports the signature of April 2025 as made
by an expired key. Apache Groovy's Gradle settings trust both keys for these
groups.

The jars' own files count 518 bug patterns in SpotBugs and 144 in Find
Security Bugs. The issue counted 139 for Find Security Bugs. A planted run
showed that Find Security Bugs loads under SpotBugs 4.10.5, though its
`pom.xml` builds it against 4.8.6. Its patterns, such as `HARD_CODE_KEY` and
`STATIC_IV`, fire in the image tests, and others fire on public code.

The authors' default set ran on the classes of seven public builds, with each
module's classpath. It gave 825 findings in main code. 466 came from the
category "malicious code", most of them `EI_EXPOSE_REP` and `EI_EXPOSE_REP2`.
Another 130 were `CT_CONSTRUCTOR_THROW`. Both guard against untrusted code in
the same JVM, which the Security Manager once confined. Java 24 disabled the
Security Manager for good, in JEP 486.

The user chose on 21 December 2026 to run the authors' default set, with each
category at the level of its ForePass category. So malicious code, bad
practice, style, and performance are notes, per decision D33. The other
choices were to omit malicious code by default, or to report each finding as a
warning. The settings `spotbugs_skip`, `spotbugs_threshold`, and
`spotbugs_effort` change the set.

On the seven builds the chosen set gives 140 warnings and 685 notes. These
counts come from ForePass's runner on each kept build. A prototype run that
passed a source path counted one more, in a class that a plugin generates.

Six patterns are errors, each for code that cannot do what it says. An image
test plants a true case and a near miss for each, and only the true case gives
an error. None of the six fired on the seven builds, at the default threshold
or at the low one with the "max" effort. Several are twins of PMD's error
rules, such as `FE_TEST_IF_EQUAL_TO_NOT_A_NUMBER` for `ComparisonWithNaN`.

Planted code that works showed that three more patterns are not certain:

- `DC_DOUBLECHECK` fired on double-checked locking of an object whose fields
  are all final. Section 17.5 of the Java Language Specification makes that
  object safe to read once its constructor ends. PMD's `DoubleCheckedLocking`
  fired on the same code, and on a `String` field.
- `EC_UNRELATED_TYPES` and `GC_UNRELATED_TYPES` fired, at the low threshold,
  on two classes whose `equals` accepts each other. PMD's
  `CollectionTypeMismatch` fired on the same code, and on a list of
  `ArrayList` searched for a `LinkedList`. The contract of `List.equals` makes
  two lists with the same elements equal.

So these five are warnings. With a supertype missing from the classpath,
SpotBugs reported neither unrelated-type pattern. It reported
`DC_DOUBLECHECK` for a reference field only, not for an `int` or a `long`.

`RCN_REDUNDANT_NULLCHECK_WOULD_HAVE_BEEN_A_NPE` was an error at first. SpotBugs'
own text says that the check may only be redundant, and a planted check in a
later statement fired. So it is a warning.

PMD's planted cases for its 57 default rules for main code ran through
SpotBugs. They ran at the default threshold, and at the low one with the "max"
effort.
Its six JUnit rules check tests, which SpotBugs does not read. 28 PMD rules
have a SpotBugs pattern that reports the same defect at the same line:

- In twelve pairs both report exactly one defect, such as `EqualsNull` and
  `EC_NULL_ARG`. A suppression of one covers the other.
- In sixteen, one side reports more. An example is `CloseResource` with
  `OS_OPEN_STREAM`, `ODR_OPEN_DATABASE_RESOURCE`, and
  `OBL_UNSATISFIED_OBLIGATION`. The merged view counts the issue once, and a
  suppression covers only its own rule.

Each pair keeps one ForePass category, so the SpotBugs side takes PMD's
category where they differed. Four pairs do not merge, because the tools
report different lines. An example is `DoubleCheckedLocking` and
`DC_DOUBLECHECK`, where PMD reports the method and SpotBugs the check inside
it. An image test passes each planted pair through the normalizer, and the
merged view holds one row that names both tools.
On Commons Lang, no line had both a PMD and a SpotBugs finding.

Each finding names its taxonomy row in the SARIF property `forepass/row`. Task
#448 asks for a row for each bug type. At first 315 of the 662 patterns fit no
row: 61 security patterns and 254 others. The user chose on 21 December 2026
to add grouped rows inside the existing categories. The other choices were a
category alone, or rows for the security patterns only.

The rows came in this order:

- An existing row in the pattern's category, such as T06-04 for dead code and
  T06-09 for finalizers. JEP 421 deprecated finalization for removal in Java 18.
- An existing row in another category with the same level. Examples are the
  `USO_` and `USBC_` locks in T04-13, and the validation-order patterns in
  T11-02.
- The row of a PMD rule for the same defect, such as `DE_MIGHT_IGNORE` with
  `EmptyCatchBlock` in T05-10. Two public `SE_BAD_FIELD` findings and one
  `CN_IDIOM_NO_SUPER_CALL` moved this way from notes to warnings. So the totals
  are 140 warnings and 685 notes.
- Fourteen new rows, written as defects: T01-37 to T01-41, T06-10 to T06-16,
  and T08-14. T01-41 and T06-16 hold what no other row holds.

So SpotBugs serves 52 rows. An image test checks that each pattern of the image
has a row in its own category, or reports no defect. Ten patterns report no
defect: `NOISE_*`, `TESTING*`, `UNKNOWN`, and `SKIPPED_CLASS_TOO_BIG`. SpotBugs'
engine reports the last one for a class too big to analyze, so the runner names
such classes in its note. 22 patterns come from detectors that SpotBugs
disables by default, and they have rows too. On the seven builds and the
sample, each finding has a row.

Row T01-40 holds markers for entry points and input sources, such as
`SERVLET_PARAMETER` and `JAXRS_ENDPOINT`. A marker is a place to review, not a
defect. The user chose on 21 December 2026 to keep these markers as warnings,
like other security findings, and to tune the level later.

Nine more facts came from the runs:

- SpotBugs honors `@SuppressFBWarnings` in every inline mode. The option
  `-omitVisitors NoteSuppressedWarnings` did not change that. One of SpotBugs'
  ordering rules re-enables the detector, which runs before each reporting
  detector. So the suppression finder reports each annotation, with its
  `justification` as the reason.
- SpotBugs names each file relative to a source folder. ForePass finds it in
  the source folders of the built modules, and omits a finding in a class with
  no source file in the target.
- SpotBugs lists names of its own type analysis as missing classes, such as
  `<bottom>`. The runner names only Java class names.
- No default detector reads source text. `SwitchFallthrough` and
  `DroppedException` read it only when the system properties
  `findbugs.sf.comment` and `findbugs.de.comment` are set. So the runner
  passes no source path.
- A file can sit in a folder that does not match its package, as one in the
  Keycloak quickstarts does. ForePass finds it by its name and its `package`
  line.
- With no network, the container's host name resolves to no address, and
  SpotBugs' logging reports an error. The runner sets the host name to
  `localhost`.
- Maven Resolver holds three source files at one path in two modules, for its
  multi-release builds. ForePass names the file of the module whose classes
  hold the class, and the note counts the findings that both modules compiled.
- SpotBugs ignores a pattern in a filter that does not exist. So ForePass
  checks each name of `spotbugs_skip` against the pinned pattern list, and a
  misspelled name fails the run. An image test keeps the list equal to the
  image.
- No secret value reaches a message. A planted password and key gave
  `DMI_CONSTANT_DB_PASSWORD`, `HARD_CODE_PASSWORD`, and `HARD_CODE_KEY`, and the
  values appear nowhere in the SARIF.

`forepass code` ran on Commons Lang in the modes `always` and `never`. SpotBugs
gave the same 126 findings in both, because it honors its annotations either
way.

### Error Prone and NullAway, with Task #449

Task #449 runs Error Prone 2.54.0 and NullAway 0.14.4 on 21 December 2026.
They run in the image `forepass/errorprone:2.54.0` on the approved Temurin base. Error
Prone 2.54.0 was published on 14 December 2026, so it meets the seven-day
rule. It needs JDK 21 or newer. The approval of 20 December 2026 names both
tools. The image checks six jars from Maven Central, each by SHA-256 and by
its PGP signature:

- Error Prone's `error_prone_core`, signed by Liam Miller-Cushon's key
  `EE0CA873074092F806F59B65D364ABAA39A47320`, "Error Prone releases". The
  `KEYS.txt` of Google's turbine project lists the same key.
- EISOP's `dataflow-errorprone` 3.41.0-eisop1, the version that Error Prone's
  parent pom names. Werner Dietl's key
  `7186BBF993566D8C2F4F7ED7D945E643368FEF62` signed it in December 2023. The
  key expired in 2021, so gpg reports an expired key.
- NullAway, signed by the Uber Open Source Program key
  `0C435808EE750CC72A8BA847136EA64D9C8C7A0F`, made on 9 October 2026.
  NullAway 0.14.0 and earlier used key `2F73DAE490984549`. A release workflow
  joined NullAway's repository on 25 September 2026, in pull request #1892,
  and releases from 0.14.3 on use the new key.
- The Checker Framework's `dataflow-nullaway` and `checker-qual` 4.3.1, which
  NullAway 0.14.4 names. The signer is the key
  `19BEAB2D799C020F17C69126B16698A4ADF4D638`, "Checker Framework (Official
  Release)".
- JSpecify 1.0.1, signed by Chris Povirk's key
  `41CD49B4EF5876F9E9F691DABAC30622339994C4`. His GitHub account lists this
  key.

Gradle's own dependency verification file trusts the EISOP, NullAway, and
Checker Framework keys for these groups.

Error Prone runs inside javac, so ForePass compiles each module again in its
own pass. Three facts decided how:

- Error Prone's install page names `-XDcompilePolicy=simple` and
  `--should-stop=ifError=FLOW`. On JDK 21 it also needs
  `-XDaddTypeAnnotationsToSymbol=true`, which the page's command-line example
  omits. Without it, Error Prone stops with an error.
- javac's `-XDrawDiagnostics` names only a file's base name. So ForePass's own
  small driver in the image calls javac with a diagnostic listener, and writes
  each diagnostic with its full path.
- javac stops after 100 errors and 100 warnings. The pass raises both limits.

The pass needs each module's javac options, such as its release and its
annotation processors. So ForePass's own build runs javac in its own process,
through a wrapper that copies each argument file. Maven's compiler plugin then
passes one `@file` argument, which plexus-compiler writes with javac's
escapes. A POM that sets `fork` to `false` keeps javac in Maven's JVM, so no
argument file exists. Commons Lang, through `commons-parent`, does this. The
pass then compiles each source folder against the module's classes and
classpath, at the module's release.

The wrapper passes Maven's own JVM options to javac, with `-J`. Gson's
`.mvn/jvm.config` holds the `--add-exports` options that its own Error Prone
run needs. Without them, Gson's build failed in the wrapper's javac. Rebuilds
of Maven Resolver and Maven Surefire gave the same class folders as before.

The pass ran the authors' default set on the seven public builds of the
SpotBugs section. It gave 1,230 findings in main code, and none was an error.
The user chose on 21 December 2026 to give each check a taxonomy row, and to
let its category set its level. So 1,136 are notes and 94 are warnings. The
other choices were Error Prone's own levels, or a warning for each finding.

The most common notes were `MissingOverride` with 183, `MissingSummary` with
124, `InlineMeSuggester` with 107, and `ReferenceEquality` with 101. The most
common warnings were `StringCaseLocaleUsage` with 15 and `StringSplitter` with
13.

At first `InvalidBlockTag` gave 707 findings. Maven Resolver declares tags such
as `noextend` for the Javadoc tool, in the `tags` of `maven-javadoc-plugin`,
and 704 of the findings named such tags. The other three named `@returns`, a
real typo. So the pass reads the declared tags and omits their findings. The
user chose category 6 and the level note for the 21 Javadoc checks, in the new
row T06-17.

Three checks are errors: `EqualsNaN`, `SelfAssignment`, and
`InfiniteRecursion`. On the planted cases of the SpotBugs image test, each
fired only on the true case of its SpotBugs twin. Three checks fired on the
planted code that works, so they are warnings. `DoubleCheckedLocking` fired on
the object whose fields are all final. `EqualsIncompatibleType` and
`CollectionIncompatibleType` fired on the two classes whose `equals` accepts
each other.

The planted pairs of PMD and SpotBugs ran through the pass. Error Prone
reported 16 checks at the line of their pair, such as `EqualsNull`,
`FallThrough`, and `UnusedVariable`. In seven, each tool reports exactly one
defect, so a suppression of one covers the others. Each check takes the
category of its PMD rule or SpotBugs pattern, so `BoxedPrimitiveConstructor`
moved to T06-09.

`DoNotCall` fired at the `Thread.run` call, and the removal
warning at the `finalize` call. Neither merges, because each also reports
other code. Error Prone reported none of the lazy initialization, float loop,
`toArray` cast, `notify`, uncalled method, null check, resource, or static IV
pairs.

NullAway ran on none of the seven builds, because their main code has no
nullness annotation. One `@Nullable` import of keycloak-orgs is in a test
file. Two more public projects checked both triggers:

| Project | Trigger | NullAway findings |
|---|---|---|
| jsoup | JSpecify's `@NullMarked`, in 7 files | 105 |
| google-java-format | `@Nullable` imports in 3 packages | 84 |

The suppression finder counts a `@SuppressWarnings` value that the pass
honors, such as a check name or `"deprecation"`. On the ten public checkouts
this added 247 findings, 75 in main code and 172 in tests. The pass compiles
main code only, so nothing that ForePass runs honors the ones in tests. The
user chose on 21 December 2026 to count them only in the code that the pass
compiles. The setting `errorprone_suppressions` counts them everywhere.

NullAway checks its own `@SuppressWarnings` names before it reports, per its
`ErrorBuilder`, and no option disables this. So it honors them in every
inline mode, and the runner's note says so. Error Prone itself honors
`-XepIgnoreSuppressionAnnotations` in the modes `forepass` and `never`.

Gson runs Error Prone in its own build. Its flags enable 47 checks that are off
by default, and disable 6. Per decision D36, the pass runs the 47 too, and
still runs the 6. It takes a target's own NullAway packages the same way. On
Gson the pass gave 2 findings.

Four more facts came from the runs:

- A check can report one line at two columns, with the same message. A full
  `forepass code` run on jsoup kept one of each such pair, because the
  fingerprint holds the rule, the file, the line, and the message. So the
  runner now counts them once too. The counts above come after this change.
- jsoup's build ran Animal Sniffer, which downloads an API signature, so it
  failed with no network. The setting `java_build_skip_plugins` now skips it.
- A second pass in one output folder failed on OrbStack, which kept a stale
  view of the removed job folder. Each pass now makes a new folder.
- No secret value reaches a message. The pass masks each string literal of a
  message, and a planted test checks the SARIF and the note.

### Opengrep rules, with Task #451

ForePass writes nine Opengrep rules for the Java patterns of the proposed
Keycloak checks, per Q18. Five are generic Java rules, in
`rules/opengrep/forepass/forepass-java.yaml`. Four are for Keycloak extensions,
in `forepass-keycloak.yaml`. Each rule names its row in its metadata, as
`forepass-row`. The categories code reads it, so each rule takes the category of
its row.

| Rule | Row | Proposed check |
|---|---|---|
| `forepass.keycloak.realm-resource-without-caller-check` | T01-08 | A realm resource with no check of the caller |
| `forepass.java.in-memory-replay-guard` | T16-10 | A one-time token in a field or a static map |
| `forepass.java.redirect-built-by-concatenation` | T01-13 | A redirect address joined from strings |
| `forepass.java.token-parsed-without-signature-check` | T01-30 | A token parsed with no signature check |
| `forepass.keycloak.authenticator-clears-user` | T01-41 | An authenticator that clears the user |
| `forepass.keycloak.authenticator-sets-session-user` | T01-41 | An authenticator that sets the session's user directly |
| `forepass.keycloak.mapper-copies-broker-credential` | T01-41 | A mapper that copies an upstream token into a claim |
| `forepass.java.secret-in-log` | T09-01 | A token or personal data in a log |
| `forepass.java.outbound-call-without-timeout` | T08-03 | An outbound call with no timeout |

Facts from the primary sources:

- Keycloak 26.8.3's `AuthenticationFlowContext.setUser()` runs
  `AuthenticationProcessor.setAutheticatedUser`. That method refuses a change
  of user, then runs `validateUser()`.
- `validateUser()` refuses a disabled user and a service account's user. A
  direct `AuthenticationSessionModel.setAuthenticatedUser()` skips it.
- From commit `af9472e`, the session adapters themselves refuse a change of
  user, through `AuthenticationSessionUtils.validateUserChange`.
- `clearUser()` is deprecated in favor of `resetFlow()`, and calls it.
- Pull request 53559 fixed CVE-2026-105302. Keycloak's User Session Note mapper
  now refuses the broker's notes through
  `ProtocolMapperUtils.isRestrictedUserSessionNote()`.
- `TokenVerifier.getToken()` and `JWSInput.readJsonContent()` parse a token
  and check no signature. `TokenVerifier.verify()` runs the checks.
- `DefaultHttpClientFactory` gives Keycloak's HTTP client a socket timeout of
  5,000 milliseconds by default.

Decisions in the design:

- The issue placed the timeout rule in category 16. The taxonomy holds an
  outbound call with no timeout in row T08-03, category 8, so the rule follows
  the taxonomy. Category 8 is a note category by default.
- The issue listed `setUser` among the authenticator calls. `setUser` is the
  safe call that runs the checks, so no rule reports it.
- A rule that checks for an absence reads the whole class. A check in another
  file stays out of its view. So the realm resource rule reports only a
  provider whose `getResource()` returns `this`.
- The log rule uses taint mode, with `taint_assume_safe_functions`. Without it,
  the claims of a parsed token, such as `getAccessToken().getOtherClaims()`,
  counted as the token.
- With that option, `String.format` and the like do not carry taint. So a
  secret that a log call formats is a sink itself.
- An object that the code builds from a secret is not the secret. Spring
  Security's authentication request masks its password, for one. Only a new
  string counts.
- The token rule reports a token read from an authentication note. No API
  contract says that a note holds a verified token. A note holds whatever
  string its writer passes.
- The token rule also passes a read of only the type or the issuer. Keycloak
  reads these to choose how to verify a token.
- The redirect rule passes a fixed suffix, such as a trailing slash, because
  the host comes from the left part alone.
- The timeout rule reads `openConnection()` only when the code casts it to
  `HttpURLConnection`. A URL of the class path or of a file is not an
  outbound call.

The user chose on 22 December 2026 to report the three Keycloak checks as
warnings. The user then chose notes for the token rule, because each hit in
main code had its check in another class. The other generic rules report
warnings, and the timeout rule gives notes because of its category.

Two rules overlap with other tools at one line, per D40. The merged view
counts such a line once:

- `forepass.keycloak.authenticator-clears-user` with javac's
  `javac.deprecation`, because `clearUser()` is deprecated.
- `forepass.java.redirect-built-by-concatenation` with Find Security Bugs'
  `UNVALIDATED_REDIRECT`.

Each pair only overlaps, so a suppression of one rule does not cover the
other.

Both rules for the fixed Keycloak defects find the defects in the code before
the fixes:

- At the parent of commit `af9472e`, the clearUser rule finds each of the 6
  `clearUser()` calls that the fix removed, in four authenticators.
- At the parent of the fix of pull request 53559, the mapper rule finds 3
  hits. Two are in the OIDC User Session Note mapper, and one is in the SAML
  one.
- At Keycloak 26.8.3, after both fixes, neither rule gives a hit.

Hits on public code, after the tuning above:

| Project | Main code | Test code |
|---|---|---|
| Keycloak 26.8.3, the server's own source | 17 | 189 |
| keycloak-orgs | 16 | 1 |
| Keycloak quickstarts | 1 | 0 |
| keycloak-restrict-client-auth | 1 | 5 |
| Spring Web Services | 0 | 1 |
| Commons Lang, Maven Resolver, Maven Surefire, PetClinic | 0 | 0 |
| AssertJ, AutoValue, google-java-format, Gson, JavaParser, jsoup | 0 | 0 |

- The 61 realm resource hits in Keycloak's tree are all in its test providers,
  which check no caller.
- 15 of the 16 keycloak-orgs hits in main code are email addresses in debug
  logs. Row T09-01 counts an email address as personal data.
- The token rule gave 3 hits in the main code of the three extensions. Each
  check is in another class or step. The quickstart's action token handler
  verifies the same query parameter with an HMAC key, in another file.
- The token rule gave 7 hits in the main code of Keycloak's own server. Each
  reads claims to route, to log, or to choose a key. This record did not
  trace each one to its later check.
- Keycloak's HTTP Basic authenticator sets the session's user directly. It
  checks a disabled user itself, but not a service account's user.
- The generic rules gave no hit in the main code of the non-Keycloak projects.
  Before the change for built objects, the log rule gave one hit in Spring Web
  Services: a masked authentication request.

An image test runs `opengrep test` on the planted cases. A second image test
runs the ForePass runner on them, and checks each finding's line, row, and
level.

### Infer, with Task #459

Task #459 runs Infer 1.3.0 on 22 December 2026. Q14 made Infer its own Task.
The issue asked for Infer off by default. The user chose on 22 December 2026 to
run it by default, because skipping it is the user's choice. The setting
`infer = false` skips it.

Infer 1.3.0 was published on 12 May 2026. Its release has an archive for Linux x86_64 and none for arm64. So the image
`forepass/infer:1.3.0` is built for linux/amd64 on the approved Temurin index
digest, and an arm64 host runs it under emulation. A builder stage installs
Ubuntu's `xz-utils` to unpack the archive, and checks the archive by SHA-256.

Facts from Infer's source and the image:

- The default checkers for Java are Pulse, RacerD, Starvation,
  `inefficient-keyset-iterator`, and `fragment-retains-view`. Their issue
  types and those of the other checkers that read Java number 144. The file
  `infer-issue-types.txt` gives each a row, and an image test compares it with
  `--list-issue-types`.
- Infer reads `.inferconfig` from the working folder and its parents, unless
  `--inferconfig-path` names a file. The driver always names ForePass's own
  file. Per D36, the runner copies the checkers and issue types that the
  target's root `.inferconfig` enables, and its taint sources, sinks,
  propagators, and policies. It drops the rest, such as sanitizers and block
  lists, and names them.
- `Suppressions.ml` reads `@infer-ignore` and `@infer-ignore-every`, each
  followed by a space. The help text of `--no-suppressions` names
  `@infer-disable`, but 1.3.0 ignores it, as a planted run showed. A hidden issue stays in `report.json`, marked
  `suppressed`. `Reporting.ml` drops an issue under `@SuppressLint` or an
  annotation named after the issue type before the report, and no option
  stops this.
- `RacerDDomain.ml` treats code that takes a lock as code that can run on any
  thread. So RacerD reports races in a class that takes a lock, with no
  `@ThreadSafe`.
- Pulse reports a leak at a last access, once for each access. The runner
  reports it at the line in the issue's own file that leads to the allocation.
  It reads that line from the trace, and drops the access from the message. So one resource gives
  one finding, at the line where PMD and SpotBugs report it.

The capture reuses each module's recorded javac call, or builds one as the
Error Prone pass does. The shared code moved to `javac_calls.py`. Infer
captures each module with `--continue` into one results folder, then analyzes
them at once.

On ten public builds, Infer took 6 to 125 seconds under emulation. It gave 117
findings in main code: 67 races, 36 null dereferences, and 14 leaks. jsoup
gave 50 of the races, in classes that take a lock. A check by hand of six null
and leak findings found four false positives. In the other two, the code does
not rule out the defect. Two were
guarded by Spring's `Assert.notNull` and Guava's `Strings.isNullOrEmpty`, which
Infer does not read.

The issue called Infer slow, but these runs do not show
it. So the user turned Infer on by default.

Per D40, three merge-only groups take Infer's issue types, at the lines of the
planted run. Races pair with `IS2_INCONSISTENT_SYNC` and
`UG_SYNC_SET_UNSYNC_GET`. Null dereferences pair with `NP_NULL_ON_SOME_PATH`.
Leaks pair with PMD's `CloseResource` and SpotBugs' stream patterns. In jsoup's full run, 4 of 8 leaks merged with
PMD.

A planted Maven project tested Error Prone and NullAway with the real
annotations. Error Prone's `GuardedBy` fired on a field that its own
`@GuardedBy` marks, at the line of Infer's race. Infer reported
`THREAD_SAFETY_VIOLATION` there, not `GUARDEDBY_VIOLATION`. A home-made
annotation named `GuardedBy` gave no Error Prone finding.

In `@NullMarked`
code, NullAway, Infer, and SpotBugs' `NP_NULL_ON_SOME_PATH` reported one null
dereference at one line. NullAway and SpotBugs'
`NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE` reported a nullable return at one
line, where Infer gave nothing. So `GuardedBy` joins the race group. A new null
group, `java-null-on-some-path`, holds these four rules. It stays apart from
`java-null-dereference`, whose PMD and SpotBugs pair the planted cases show.

In jsoup's full run with the final groups, 7 NullAway findings merged with
SpotBugs. Five were the same null dereference. Two joined NullAway's nullable
return with SpotBugs' dereference of `parent()` on the same line, because
NullAway reports several kinds of defect under one rule. The merged row names
both rules, and the SARIF keeps each finding.

### JaCoCo import, with Task #460

Task #460 adds the JaCoCo import to the code track on 22 December 2026. It
reads the JaCoCo XML reports that the target's own build wrote, for row
T10-04. It runs no tool, so it needs no image.

Facts from a real report and the docs:

- jacoco-maven-plugin 0.8.16 wrote `target/site/jacoco/jacoco.xml` for a
  planted project. Its root element `report` ends with one `counter` for each
  type, and the `LINE` counter gives the missed and covered lines of the whole
  report.
- The report names an external DTD, `report.dtd`, in its DOCTYPE. Python's
  expat parser does not fetch it. The import refuses a file that declares an
  entity.
- Gradle's JaCoCo plugin writes its reports under `build/reports/jacoco/`, per
  Gradle's user guide. The import takes any XML file in a `reports/jacoco/`
  folder, so it needs no file name.
- ForePass excludes `target/` and `build/` by default, and git often ignores
  them. So the import walks those folders itself, and checks the scope at the
  module folder.

The user chose on 22 December 2026 how the import reports low coverage. Row
T10-04 is a taste check. So the note always gives each report's coverage, and
a finding appears only when the setting `coverage_minimum` sets a limit. The
other choice was a finding below 80 percent by default, per G-TST-01.

### PIT and `forepass mutate`, with Task #460

Task #460 adds PIT 1.31.0 on 22 December 2026, released 14 December. Its JUnit
5 plugin is 1.2.3, from May 2025. The user chose the same day to run PIT in
its own command, `forepass mutate`, and not in `forepass code`. The user also
chose that lines with no coverage are findings, with the setting
`pit_no_coverage` to drop them. The user asked for slices, so a run can cover
some modules or some classes.

Facts from runs and from PIT's options:

- A run of four threads on jsoup made 7,319 mutants in 73 classes in about an
  hour, and was not done. The partial counts were 5,190 KILLED, 1,295
  SURVIVED, 668 NO_COVERAGE, 164 TIMED_OUT, and 2 MEMORY_ERROR. The slice
  `org.jsoup.helper.*` took 36 seconds, with 65 survived lines and 228 lines
  with no coverage. Two survived lines checked by hand were real gaps: a call
  that the tests do not check.
- PIT writes `mutations.xml` as it goes, with the root attribute
  `partial="true"`. It reports a class when each of its mutants is done. So a
  run that stops keeps the classes that it finished. On jsoup, no class was
  done after 8 minutes, at 4 threads or at 18.
- At 18 threads on 18 processors, PIT logged 24 TIMED_OUT mutants in 4
  minutes of jsoup, and 4 at 4 threads. PIT counts TIMED_OUT as caught, so
  the default is half the host's processors.
- The command line needs `junit-platform-launcher` at the version of the
  target's platform. Without it, the coverage worker fails on
  `LauncherFactory`. The build copies it under the network grant.
- The JUnit 5 plugin on the classpath breaks a module whose tests use JUnit 4
  alone. PIT's coverage worker exits with UNKNOWN_ERROR. Without the plugin,
  PIT ran the JUnit 4 tests. So the image keeps the plugin apart, and the
  runner adds it for a module with `junit-platform-engine`.
- PIT names a failing test that `--skipFailingTests` drops only in its verbose
  log, as `SEVERE : Description [testClass=...]`.
- The default filter FANN skips `Generated`, `DoNotMutate`, and
  `CoverageIgnore` by simple name. `--features=+FANN(annotation[Generated])`
  keeps only `Generated`, and `-FANN` drops all three. A planted run showed
  each case.
- The XML report runs without `pitest-html-report` and its two template jars,
  which have no PGP signature on Maven Central. Each other jar is signed. The
  image lists each key's tie to its project.

The test of the whole command downloads JUnit from Maven Central, since no
image holds it. It runs only with `FOREPASS_IMAGE_TESTS=1` and
`FOREPASS_NETWORK_TESTS=1`.

The work found one defect in every containerized runner. On a time limit, the
command runner killed the runtime's client, and the container kept running.
Each container now has a name, and the runner stops it by that name.

#### Code in other languages, with Task #483

Gradle writes each language's classes to its own folder, such as
`build/classes/groovy/test`. The export named only a module's Java folder, so
PIT saw no Spock spec and no Kotlin test. A Java test that called a Groovy
class of its own module could not load it. PIT 1.31.0 reads tests in each
folder of the classpath that is not a jar or a zip file, as its
`ReportOptions.createPathFilter` shows. So a folder on the classpath is enough
for PIT to run its tests.

PIT's FAQ says that its mutants of a language it does not support are mostly
junk. PIT 1.31.0 has two filters of its own. `FGROOVY` drops each mutant of a
class with a Groovy runtime interface. `FKOTLIN` drops only Kotlin mutants of
line 0.

GMavenPlus and kotlin-maven-plugin write into `target/classes`. So on
Maven, PIT mutated Kotlin classes, and found no source file for them. By
default ForePass now skips each Kotlin or Scala class, by its `SourceFile`
attribute. The setting `pit_other_languages = true` mutates them, and finds
their files in `src/main/kotlin` or `src/main/scala`.

| Run | Before | After |
|---|---|---|
| Planted Gradle build: a Java test that calls a Groovy class, and a module of Spock specs only | The Java test failed, and the second module did not run | 8 mutants, each killed |
| Planted Maven build with GMavenPlus | 5 mutants of the Java class. `FGROOVY` skipped the Groovy class | The same 5 mutants, each killed |
| Planted Maven build with kotlin-maven-plugin | 6 mutants, 4 of them Kotlin's. 1 line had no source file | 2 mutants, and the note counts 1 Kotlin class. With the setting, the finding names `src/main/kotlin/demo/Util.kt` |
| xvik/spock-junit5 at 44515089, 20 Java classes and Spock tests | 494 mutants, each with no test | 494 mutants: 347 killed, 92 survived, 50 with no test, 5 timed out |

Testcontainers' `spock` module holds Groovy main code only. ForePass's Gradle
build skips a project with no Java file, so the module has nothing for the Java
tools, before or after the change. This comes from its file tree and the build
code, not from a run.

`forepass code` on the planted Gradle build gave the same notes and no
findings before and after the change. ArchUnit read the 2 Java classes, and not
the Groovy class.

### Jazzer and `forepass fuzz`, with Task #461

Task #461 adds Jazzer 0.30.0 on 22 December 2026, released 24 February. The
user chose the same day to run it in its own command, `forepass fuzz`, for 5
minutes on each fuzz test by default. The user also allowed the Jazzer
container alone to run programs from its `/tmp`.

Facts from runs and from Jazzer's sources:

- Jazzer unpacks `libjazzer_driver.so` into the JVM's temporary folder and
  loads it. Under the `/tmp` of every other container, the load fails with
  "failed to map segment from shared object". With programs allowed, the
  planted crash took about one second to find.
- The Maven Central jar holds the native driver for Linux on x86-64 and arm64.
  Each of the three jars has a valid signature by the key in Jazzer's
  `deploy/maven.pub`, which its README names.
- `java -cp ... com.code_intelligence.jazzer.Jazzer --target_class=C
  --target_method=m` runs one `@FuzzTest` of a class with several. A file
  argument runs that input once, and the replay gives the same deduplication
  token as the fuzzing run.
- With `--keep_going`, Jazzer exits with code 0 even when it found failures.
  So the runner reads the failing inputs that it wrote, not its exit code.
  `--ignore` with a token makes Jazzer skip that failure.
- libFuzzer's own limits are 1,200 seconds for one input and 2,048 MB. The
  runner sets 25 seconds and 2,560 MB, the limits of OSS-Fuzz.
- A timeout prints the stack of every JVM thread. The runner reads the main
  thread. The line where the dump catches a loop varies between runs, so a
  timeout is keyed by its method.
- The same option on Jazzer's command line replaces a parameter in
  `junit-platform.properties`, such as `jazzer.disabled_hooks`. Jazzer reads
  the file in this launch mode too. With `jazzer.ignore` set to a crash's
  token, its replay printed only libFuzzer's "Executed" line, as a pass would.
  An empty `--ignore=` brought the crash back. So the runner sends the empty
  option in each step, and a replay passes only on the "Executed" line with no
  failure.
- Jazzer's `ExceptionUtils` wraps an `OutOfMemoryError` and a
  `StackOverflowError` as `FuzzerSecurityIssueLow`. The titles are "Out of
  memory (use '-Xmx...' to reproduce)" and "Stack overflow (use '-Xss...' to
  reproduce)".
  A planted allocation loop gave the first, and Jazzer went on fuzzing after
  it. The runner reads them as an out-of-memory input and a crash.
- JUnit's Jazzer keeps its corpus in `.cifuzz-corpus` of its working folder.
  So the runner mounts the fuzz state's corpus there, in the module folder of
  the build's copy. A rename of that folder just before a container started
  left a stale read-only folder in the container, on Docker under OrbStack. So
  the runner seeds from a committed corpus in place, and mounts over it.
- libFuzzer's own memory limit also ends the process, with "ERROR: libFuzzer:
  out-of-memory". No planted run reached that limit before the heap limit, so
  the runner's reading of that line is not yet checked on a real run. A planted run showed the OS command injection detector firing again.
- The titles of the bug detectors come from the class files of Jazzer 0.30.0.
  The bait class `jaz.Zer` reports "Remote Code Execution". The expression
  language and template detectors have no title of their own. Their payloads
  load the bait class or run a command.
- A project can name only `junit-jupiter-api`, and Surefire adds the Jupiter
  engine while the tests run. Without the engine, Jazzer reads a `@FuzzTest`
  class as a plain harness and fails. The build now adds the engine, as for
  PIT's launcher.

Runs on public Maven projects, at 30 seconds for each fuzz test:

- OWASP json-sanitizer at `fddfc11`: 1 fuzz test, no failure.
- ethlo/itu at `8e5d20e`: 5 fuzz tests, after the engine fix. One crash, an
  `IndexOutOfBoundsException` from the library's argument check: length 5
  exceeds an array of 4. The test helper builds the array from the String's
  ISO-8859-1 bytes, and passes the String's length. The two differ only for a
  String with a surrogate pair, which ISO-8859-1 encodes as one byte. So the
  fault is in the test helper, and each message now names the first three
  frames of the target's code.
- ning/compress at `fd18d51`: 7 fuzz tests, no failure. The project names
  Jazzer 0.28.0, and ForePass ran 0.30.0 in its place.
- Jazzer's own `examples/junit` at tag v0.30.0 did not compile, since its pom
  pins Jazzer 0.24.0 and its source uses newer APIs.

The test of the whole command downloads JUnit and an older Jazzer from Maven
Central. It runs only with `FOREPASS_IMAGE_TESTS=1` and
`FOREPASS_NETWORK_TESTS=1`.

### AI rules, with Task #473

The survey found no open-source tool with Java rules for category 3. So
ForePass wrote the pack `forepass-ai-java`, with eleven rules and two
collectors. Each rule runs by default.

The API names come from the source of each library. LangChain4j and Spring AI
were read on their main branches, 1.26-SNAPSHOT and 2.1.2-SNAPSHOT, on 27
December 2026. The others were DJL 0.41.0, Weka 3.8, and ONNX Runtime's main
branch. The SDKs were OpenAI's 5.12.1 and Anthropic's 3.27.0.

The pack ran on public code that calls a model, and on public code that calls
none. The counts are findings of each rule on 27 December 2026.

| Repository | Findings |
|---|---|
| langchain4j-examples | 83 token, 11 template, 5 unpinned model, 1 joined prompt |
| spring-ai-examples | 3 tool argument, 2 joined prompt |
| spring-petclinic-ai | None |
| spring-petclinic-langchain4j | 1 joined prompt |
| azure-search-openai-demo-java | 1 system prompt, 1 joined prompt, 1 token |
| quarkus-langchain4j | 6 token, 4 template, 1 unpinned model |
| openai-java | 21 token |
| anthropic-sdk-java | None |
| LangChain4j | 346 token, 17 unpinned model, 10 template, 4 joined prompt, 2 tool argument, 1 reply in SQL |
| Spring AI | 70 unpinned model, 18 token, 5 joined prompt |
| DJL | 38 unpinned model |
| Smile | 1 unsafe format |
| Tribuo, langchain4j-embeddings, langchain4j-spring | None |
| Keycloak, Scoold, rskj, caffeine | None |

All rows come from one run of the pack as committed with Task #473. Most token
findings are in tests and examples, which build a model with no limit. Each
finding that was read was true for its rule. The three tool findings in Spring
AI's examples are file paths that the model chooses, in one document provider.

Spring AI's 70 unpinned models are mostly tests that build
`TransformersEmbeddingModel` with its default model. Spring AI loads that model
from a branch of GitHub. Three of them were read, and each was true. Smile's
finding is its Spark module, which reads a model with a plain
`ObjectInputStream`. No public code that was read loads a model from what a
request names, so the size rule found nothing.

Four changes came from these runs. The token rule skips Spring AI's builders
with options, which gave 113 false findings in Spring AI. The address rule
skips a line of a comment, which gave one false finding in Tribuo.

The tool rule stops at the body of an HTTP reply. Five weather tools in Spring
AI's examples asked a fixed host, then followed an address in its reply. And
the tenant check reads a search only in a file that imports LangChain4j or
Spring AI. Keycloak's SCIM client has a `SearchRequest` of its own.

The format rule reads a cast of `readObject()` to a type whose name ends in a
word such as `Model`. A search of every local Java tree, from Keycloak to
caffeine, found that cast only in model code. Tribuo's liblinear models set an
`ObjectInputFilter` first, so the rule skips them. The rule skips Swing's
models, such as `DefaultTableModel`, by name.

The tenant check ran with a tenant column on two repositories:
langchain4j-examples with `userId`, and quarkus-langchain4j with `tenant_id`.
In each, the filtered searches were less than half, 10 of 59 and 3 of 49. So
the check named no outlier, and its note gave the counts. With `outlier_share = 0`,
the check named the 49 searches without the filter in langchain4j-examples.
Each of the seven that were read sets no filter. Those are separate examples,
so the default share fits them better.

Neither the tenant check nor the size rule has a true finding in public code.
On 28 December 2026 the user accepted their planted cases as the proof, with
Tasks #486 and #487. Such code is likely private, as in a multi-tenant service.

### Architecture checks, with Task #474

Category 7 has no runner in any language yet, so Task #474 surveyed it for
Java first. Rows T07-01 to T07-03 need a graph of which class uses which. Rows
T07-04 to T07-06 are custom checks for every language, so Java needs no runner
of its own for them.

| Option | License | State on 27 December 2026 | Result |
|---|---|---|---|
| ArchUnit | Apache-2.0 | 1.5.1, released on 25 September 2026 | Chosen. It runs as a library from a `main` method and reads class folders |
| jdeps | GPL-2.0 with the Classpath Exception | Comes with each JDK | Chosen as the second tool, per decision D40 |
| ForePass's class file reader | GPL-3.0-or-later | `java_classes.py` reads class headers | Not chosen. Extended with descriptors, it matched jdeps edge for edge on five jars |
| JDepend | MIT | Last change on 10 April 2020 | Not chosen. Not maintained |
| Deptective | Apache-2.0 | Last change on 27 February 2023 | Not chosen. Not maintained, and it runs inside javac |
| jQAssistant | GPL-3.0 | Active | Not chosen. It loads the code into a graph store, which is more than these rows need |

The user chose ArchUnit and jdeps on 27 December 2026. Each reads the class
uses, and ForePass checks both with one set of rules. The section
`[architecture]` names each component once, with its Java packages. The user
also chose strict layers, so a layer may use only the layer right below it.
The setting `layers_skip = true` allows a skip.

Package cycles are the norm in public Java. jdeps read 12 public jars from
Maven Central, and each has at least one group of packages that reach each
other. So without components, no rule runs, and the run's message counts the
package cycles.

| Jar | Packages | In a cycle group | Groups |
|---|---|---|---|
| jsoup 1.24.1 | 7 | 7 | 1 |
| commons-compress 1.28.0 | 36 | 28 | 2 |
| caffeine 3.3.1 | 2 | 2 | 1 |
| keycloak-services 26.8.4 | 210 | 161 | 3 |
| langchain4j-core 1.25.0 | 82 | 66 | 1 |
| tribuo-core 4.3.2 | 16 | 12 | 1 |
| smile-core 7.4.0 | 27 | 8 | 2 |
| DJL api 0.41.0 | 56 | 39 | 3 |
| junit-platform-engine 6.2.0-M1 | 8 | 2 | 1 |
| testcontainers 2.0.5 | 451 | 216 | 22 |
| velocity-engine-core 2.5 | 18 | 13 | 1 |
| spring-ai-model 2.1.1 | 42 | 5 | 2 |

The two tools read different uses. ArchUnit reads a class only when the code
uses it. jdeps reads each class of the constant pool. Since JDK 8, javac keeps
the class of each constant that it copies into a class, per bug JDK-7153958.
So jdeps reads a use of a constant, and ArchUnit does not. ArchUnit reads a use
in an annotation, and jdeps does not.

On keycloak-services 26.8.4, jdeps read 221 package edges that ArchUnit did
not, and ArchUnit read none that jdeps did not. One such edge is a use of
`AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE`, a constant. On
langchain4j-core 1.25.0, ArchUnit read 14 edges that jdeps did not, each an
annotation such as `@Internal`. The planted sample holds one case of each.

Four facts of jdeps came from these runs:

- jdeps hides a use inside one archive by default, and a class folder is an
  archive. So ForePass passes `-filter:none`.
- Given a module folder, one with `module-info.class`, jdeps resolves the
  module's requirements first. It stops when one is missing, and
  `--class-path` and `--ignore-missing-deps` do not help.
- With the requirements on the module path, jdeps stopped on 2 of JUnit's
  modules. One path holds `assertj-core`, a multi-release jar, and jdeps needs
  a release named for it. Another holds two Groovy jars that export one
  package. So ForePass passes the class files of each folder, without
  `module-info.class`, and jdeps resolves no module. On keycloak-services, the
  class files gave the same 44169 class pairs as the folder.
- jdeps of JDK 21 read a class file of Java 25. So did ArchUnit, on JDK 21.

ArchUnit's signing key is TNG's `DB467D22A2666D061FDD120DB5BD4591883D638C`.
Gradle's own verification metadata trusts it for ArchUnit, and it signed
1.4.2, 1.5.0, and 1.5.1. The key expires on 11 February 2027. A test with
gpg's faked time showed that gpg still reports a valid signature for a release
signed before that date.

#### Runs

JUnit enforces its own architecture with ArchUnit, so its rules are a check of
ForePass's. JUnit's `freeOfGroupCycles` test forbids a cycle between
`org.junit.jupiter`, `org.junit.platform`, `org.junit.start`, and
`org.junit.vintage`. Its `freeOfPackageCycles` test forbids a cycle between
any two packages, except five uses that it lists, each with an issue.

ForePass built junit-framework's main branch of 23 December 2026, 20 modules
with Gradle. Each component held one of the four top-level packages:

- Both tools found no cycle, as JUnit's test asserts.
- With one component for each of 72 packages, ArchUnit found 4 cycle groups.
  Each group holds one of the uses that JUnit's test lists.
- jdeps found the same 4 groups. One holds `org.junit.jupiter.api.io` too,
  because `Constants` copies constants of that package.
- jdeps found a fifth group in junit-vintage-engine. Its `discovery` and
  `execution` packages import `org.junit.vintage.engine.Constants`, and javac
  copies those constants. JUnit's own test uses ArchUnit, so it sees neither
  use.
- The merged view held 6 rows: 3 from both tools, 1 from ArchUnit alone, and 2
  from jdeps alone.

The first jdeps runs could not read 2 modules, for the reasons above. The
runner named each and left its files unchecked. With the class files as input,
jdeps read all 20 modules.

On keycloak-services 26.8.4, with the source jar of the same release:

- One component for each of 40 top-level packages gave one cycle finding from
  each tool. ArchUnit's group holds 37 components. jdeps' group holds `social`
  too, so the two findings do not merge.
- A rule that `org.keycloak.utils` may not use
  `org.keycloak.services.resources` gave 4 findings from each tool, merged into
  4 rows. `GroupUtils` uses three permission evaluators of the admin resources.
  ArchUnit's lines 160, 228, 237, and 267 match the source.

The checks also ran on the sample identity provider, with a design of its
packages. A second run added a rule that forbids each use between its
packages. Its results went to its team, per the rule on results about a sample.

## Keycloak disclosures of December 2026

Q19 asked which recent problems the checks should catch. The user named the
latest Keycloak disclosures from Red Hat. Keycloak 26.8.3, released on 15
December 2026, lists 37 security fixes in its release notes. They carry 40
CVE ids, because three of the fixes carry two ids each. Red Hat rates
CVE-2026-127227 as critical, with a CVSS 3.1 score of 9.6. It is an account
takeover in the identity brokering flow.

The upstream issues of CVE-2026-127227, CVE-2026-133222, and CVE-2026-114461
carry the labels `release/26.8.3`, `release/26.6.10`, and `release/26.4.19`.
On 19 December 2026, Maven Central held 26.8.3 and no 26.6.10 or 26.4.19. Its
26.6 line ends at 26.6.4. So 26.8.3 is the only community release with these
fixes. Red Hat named 26.6.10 in an advisory for the Red Hat build of Keycloak,
which is not on Maven Central. This step did not test which releases each flaw
affects.

Each CVE falls in one of three groups:

| Group | CVEs | What ForePass can do |
|---|---|---|
| A flaw inside Keycloak itself | Nearly all, such as SAML signature checks, CIBA, UMA, and admin permissions | Report that the Keycloak version is behind. ForePass cannot find the flaw in the target's code, because it is not there |
| A flaw that an extension could repeat | CVE-2026-114461 and CVE-2026-127227, a user that changes during a flow. CVE-2026-105302, a mapper that exposes upstream tokens | The Keycloak checks above |
| A flaw in a library that Keycloak ships | The PostgreSQL driver, the MariaDB driver, ASM, Jackson, and Vert.x | An advisory lookup on the image or the classpath. Grype reads the image |

The advisory lookup misses the first group today. The OSV data returned no
vulnerability for `org.keycloak:keycloak-services` 26.8.2, a release that the
issue of CVE-2026-127227 names as affected. Its OSV record names a git commit
range and no Maven package. Keycloak's own GitHub advisories list one CVE since
October 2026. So osv-scanner on a `pom.xml` reports none of these CVEs.

Dependency-Check reports none either. On 24 December 2026, it matched
`keycloak-services` 26.8.2 to the NVD product `keycloak:keycloak`, and found no
CVE. The NVD records of CVE-2026-127227 and CVE-2026-114461 have the status
"Awaiting Analysis", and name no product, so no CPE match can find them.

So the Keycloak version check carries this case. Task #453 built it:

- It reads the Keycloak version of each Keycloak server artifact in a
  `pom.xml`, through its properties and its parent poms in the target. It also
  reads the tag of each official Keycloak base image in a Dockerfile, on Quay
  or on Docker Hub.
- It compares each version with pinned release data. The versions come from
  Maven Central, and the dates and CVE ids from Keycloak's GitHub releases.
  Central holds four versions with no GitHub release, such as 26.4.3. A
  maintainer refreshes the data with `scripts/refresh_keycloak_releases.py`,
  so a scan stays offline. The issue #98 grant can add a refresh at run time.
- Keycloak's `RELEASES.md` defines the supported lines. The latest minor line
  receives patch releases, and the previous minor line stops when a new one
  ships. After a new major release, the last minor line of the previous major
  receives six months of patches.
- A version behind the latest release of its supported line is a finding. So
  is any version on a line that Keycloak no longer supports, even its last
  release. Each message gives the data date, and counts the CVE ids that later
  release notes list and earlier ones do not. It never says that the version
  is affected, because this step did not test which releases each flaw affects.
- A version that the check cannot tell gives no finding. Examples are a
  `SNAPSHOT`, a Red Hat build, a version newer than the data, a property that
  does not resolve, and an image named by digest alone.

## Maven pom.xml

| Check | Category | Tool |
|---|---|---|
| Dependency with a known vulnerability, row T02-01 | 2 | osv-scanner, issue #98, and Dependency-Check |
| Keycloak version behind the latest release of its line, row T02-19 | 2 | The Keycloak version check, #453 |
| The Keycloak version of `pom.xml` differs from the Dockerfile's base image tag, row T19-04 | 19 | The Keycloak version check, #453 |
| A version range, `LATEST`, `RELEASE`, or a `SNAPSHOT` dependency, row T02-02 | 2 | The Maven build check, #463 |
| A plugin with no version, row T02-02 | 2 | The Maven build check, #463 |
| A repository, mirror, or wrapper download over plain HTTP, or TLS checks turned off, row T02-21 | 2 | The Maven build check, #463 |
| A repository that ignores checksums, or a wrapper with no checksum, row T02-13 | 2 | The Maven build check, #463 |
| A build extension, which runs code in each build, row T02-22 | 2 | The Maven build check, a note, #463 |
| A manifest folder that Dependabot does not watch, row T02-20 | 2 | The Dependabot coverage check, #453, with twelve package-ecosystem names since #464 |

The version mismatch is in category 19 alone. A provider built against
another Keycloak version can fail when Keycloak loads it, because Keycloak
marks some SPIs as internal, which any release can change without notice.

Task #453 ran its checks on the sample identity provider, on the Keycloak
26.8.3 source, on the Keycloak quickstarts, and on two other public
extensions:

- The sample identity provider gave no false positive.
- Keycloak's own modules reach `keycloak-parent` or `keycloak-bom-parent` in
  the source, so the version check skips them. It reported nothing.
- The Dependabot check first reported each of the 189 `pom.xml` folders of
  Keycloak, whose Dependabot file has no `maven` entry. An ecosystem with no
  entry is now one note in the Dependabot file. Keycloak then gave two notes,
  for `maven` and `docker`, and the quickstarts three.
- One public extension builds against 26.8.2, one patch behind. The version
  check reported it. The other extensions gave no version finding.

The quickstarts also showed a fault of the services check of #452. Their
modules use the group `org.keycloak.quickstarts`, so the check took them for
Keycloak's own modules. It now skips a module only when its parent chain
reaches Keycloak's root pom. Four quickstart modules then name a Keycloak
artifact in the `compile` scope, but their builds bundle nothing. So the scope
rule is now a warning when a build bundles or copies dependencies, and a note
when it does not.

### Dependabot coverage for more ecosystems

Task #464 extends the Dependabot coverage check. Each ecosystem follows its
fetcher in dependabot-core at commit f34ccb4 of 19 December 2026. The map from
a `package-ecosystem` name to a fetcher is `PACKAGE_MANAGER_LOOKUP` in
`common/lib/dependabot/config/file.rb`.

The check now keeps a table of ecosystems. Each has a finder, a test for a
file with dependencies to update, and a reach: the files that an entry for a
folder makes Dependabot read. An ecosystem whose manifests a sibling's entry
also reads lists both names, so an entry of either counts.

The check leaves out manifests in test fixture folders, named `fixtures`,
`__fixtures__`, or `testdata`, and Maven's `src/test` and `src/it`. The setting
`dependabot_test_fixtures` reports them.

#### npm and bun

- `npm` maps to `npm_and_yarn`, and `bun` to `bun`. Each requires a
  `package.json`, and each reads `workspaces` the same way. So they form one
  family.
- The npm fetcher reads `workspaces` in `package.json`, as a list or as the
  `packages` and `nohoist` keys of a hash. It also reads `packages` in
  `lerna.json`, and in `pnpm-workspace.yaml` when the project uses pnpm.
- A workspace glob matches with Ruby's `File.fnmatch` and `FNM_PATHNAME`, on
  the folders that the GitHub contents API lists. A trailing `**` gains `/*`,
  so it matches the folders below and not the folder itself. `*` does not
  match a leading dot. Yarn's `!(name)` leaves names out. A pattern that
  starts with `!` names nothing.
- A path dependency is fetched with `support_file = true`. The parser drops
  the requirements of support files, so Dependabot does not update them. The
  check does not count them as watched.
- The parser reads `dependencies`, `devDependencies`, and
  `optionalDependencies`, in `DEPENDENCY_TYPES` of `npm_package_json.rb`. A
  `package.json` with none of them has nothing to update, and is not a
  manifest.

| Target | npm manifests | Findings | Notes |
|---|---|---|---|
| eslint | 7 | 1 | A note: no `npm` entry |
| undici | 2 | 0 | Its one Dockerfile finding was a test fixture |
| docusaurus | 47 | 0 | |
| primer/react | 13 | 0 | |
| backstage | 250 | 3 | Notes for `docker` and `github-actions`. `workspaces/ui`, a separate Yarn project in no entry |
| fluentui | 182 | 2 | A note for `docker`. `starter-templates/src/react-components-vite`, which the workspaces do not reach |

Before the fixture rule, backstage gave 10 more findings and fluentui 1, each
in a `__fixtures__` folder, and undici 1 in `test/fixtures`.

#### pip and uv

- `pip` maps to the Python fetcher, and `uv` to its own. Both build on the
  shared Python fetcher, so they form one family.
- The shared fetcher reads the folder's `.txt` and `.in` files that are
  requirement files, and those of each folder one level down. A file is a
  requirement file when its path holds `requirements`, or when every line
  parses as a requirement. ForePass takes the first test, and reaches the
  second kind through includes.
- It follows `-r` and `-c` includes, in turn, with
  `^-r\s?(?<path>.*\.(?:txt|in))` and the same for `-c`. They are not support
  files, so Dependabot updates them.
- Path dependencies, from requirement files, a `Pipfile`, Poetry, or
  `[tool.uv.sources]`, are fetched as support files.
- The uv fetcher reads `[tool.uv.workspace] members`. A glob matches with
  `File.fnmatch` against the folders one level under its base. The member
  `pyproject.toml` files are support files, but the uv parser reads their
  dependencies as workspace members. So they are watched, for a `uv` entry
  only.
- The parser reads `project.dependencies`, `project.optional-dependencies`,
  `build-system.requires`, `dependency-groups`, and Poetry's dependency
  sections, and the setup file parser reads four keys of `setup.py`.
  ForePass leaves out `build-system.requires`, which nearly every
  `pyproject.toml` has.

| Target | pip manifests | Findings | Notes |
|---|---|---|---|
| httpx | 2 | 0 | |
| fastapi, a `uv` entry | 1 | 0 | |
| poetry | 1 | 0 | Its other 107 Python files are test fixtures or have no dependency |
| superset | 12 | 5 | A note for `docker`. `superset-core`, an editable path dependency. Three files that no entry reaches |
| requests | 3 | 1 | A note: no `pip` or `uv` entry |
| pydantic | 4 | 1 | A note: no `pip` or `uv` entry |

#### nuget

- dependabot-core has no Ruby fetcher for `nuget`. Discovery runs in the .NET
  helper, `nuget/helpers/lib/NuGetUpdater`.
- `RunWorker` first calls `EntryPointFinder.FindRootDirectoriesAsync`. It maps
  each `.sln`, `.slnx`, and `.proj` file of the repository to the projects
  that it lists, and walks each project of a named folder up to the top of its
  chain. That folder replaces the named one. A folder with no project walks
  its own entry points, and one with neither stays.
- `DiscoveryWorker.FindEntryPoints` takes the `.sln`, `.slnx`, `.proj`,
  `.csproj`, `.fsproj`, and `.vbproj` files of each root folder.
  `ExpandEntryPointsIntoProjectsAsync` expands solutions to their projects,
  and `.proj` files to their `ProjectFile` and `ProjectReference` items.
- `SdkProjectDiscovery` builds with the `ResolveProjectReferences` target, so
  the projects that a project references are discovered too.
- MSBuild resolves properties such as `$(RepoRoot)` that a text reader cannot.
  ForePass then counts each project below that root folder as watched.

| Target | NuGet manifests | NuGet findings | Notes |
|---|---|---|---|
| Polly | 19 | 8 | `samples/` has its own `Samples.slnx`, which `Polly.slnx` at the root does not list |
| eShop | 26 | 0 | |
| kiota-dotnet, `directories: "**/*"` | 18 | 0 | |
| semantic-kernel | 139 | 35 | Projects that `SK-dotnet.slnx` does not list and no project references |
| aspire | 301 | 301 | Its one `nuget` entry names a scripts folder with no project. Aspire updates its .NET packages another way |

A repository that updates an ecosystem another way, and keeps one entry for a
small folder, gets a finding for each other folder. Aspire shows the case.
Its users can leave the folders out with `exclude-paths`, or with a ForePass
suppression.

#### gomod

- `gomod` maps to `go_modules`. The fetcher reads the folder's `go.work` when
  there is one, with the `go.mod` of each module that its `use` directives
  name. Otherwise it reads the folder's `go.mod`.
- `GoWorkParser.use_paths` reads a `use ( ... )` block, line by line without
  `//` comments, and a one-line `use` whose path starts with a dot.
  `valid_module_path?` refuses an absolute path and one that leaves the
  folder.

| Target | Go modules | gomod findings | Notes |
|---|---|---|---|
| etcd, a `go.work` | 14 | 0 | Its 3 Docker findings are in `tests/antithesis`, which no `docker` entry names |
| terraform | 11 | 10 | Modules under `internal/`, which the root `go.mod` reaches only with `replace` |
| cli | 4 | 3 | Three separate modules, under `.github/` and `script/` |

#### gradle

- The fetcher's `all_buildfiles_in_build` reads a build's build file,
  settings file, lockfile, properties, and wrapper. It adds the build file of
  each subproject, `buildSrc` and each `includeBuild`, in turn, and the
  build file's `apply from` scripts whose path holds `dependencies`. Version
  catalogs come only for the entry's folder.
- `SettingsFileParser` strips comments, and reads `include` and
  `includeBuild` arguments with one regular expression. It maps a project
  name to a path through a `projectDir` override, or by turning `:` into `/`.
- A subproject's build file name is the first build file name that the
  fetcher found, so a Kotlin root does not read a Groovy subproject.
- ForePass counts each build file below a folder as watched when an
  `include` argument has no quote, or holds `$`. Gradle evaluates such code,
  and a text reader cannot.

The Gradle runs also showed that Gradle's documentation snippets and test
source sets made most of the noise. The fixture folders now include
`snippets`, `test-fixtures`, `src/testFixtures`, and `src/` and a name ending
in `Test`, such as `src/integTest`.

| Target | Gradle manifests | Gradle findings | Notes |
|---|---|---|---|
| mockito | 27 | 0 | |
| RxJava | 1 | 0 | |
| gradle | 305 | 275, then 13 | Its settings declare subprojects with a custom `subproject` function, which Dependabot does not read. After the version rule below, 13 remain: performance test templates, a catalog, and two build files that pin a version. 1,133 more manifests are fixtures |

#### docker-compose

- `docker-compose` maps to `docker_compose`, whose fetcher lives in the
  `docker` folder of dependabot-core. It reads the files of the named folder,
  not its subfolders, whose name matches
  `(docker-)?compose(-[\w]+)?(?>\.[\w-]+)?\.ya?ml` with `match?`, so
  anywhere in the name, in any case.
- The Docker fetcher reads no YAML, so the two are separate ecosystems.
- The Compose parser reads the `image` of each service under `services`.

| Target | Compose manifests | Compose findings | Notes |
|---|---|---|---|
| getsentry/self-hosted | 2 | 1 | A test Compose file in `_integration-test` |
| authentik, 8 folders listed | 11 | 2 | `lifecycle/container` and `.github/actions/setup`, in no entry |
| paperless-ngx | 8 | 0 | |

#### cargo

- The cargo fetcher reads the folder's `Cargo.toml`. From a `[workspace]`, it
  reads each member, less `exclude`. A glob member expands over the folders
  one level under its base, with `File.fnmatch` and no `FNM_PATHNAME`. A
  `[workspace]` with no `members` key reads its path dependencies instead.
- `fetch_workspace_files` marks a file as support unless the named folder's
  `Cargo.toml` fetched it. `fetch_path_dependency_files` marks each path
  dependency as support. The parser's `manifest_files` rejects support files,
  so Dependabot does not update them.
- Cargo makes a path dependency inside the workspace an implicit member.
  Dependabot does not, so such a crate is unwatched.

| Target | cargo manifests | cargo findings | Notes |
|---|---|---|---|
| bat | 1 | 0 | Notes for `docker`, `pip`, and `gomod`, with no entry |
| helix | 14 | 0 | |
| nushell | 48 | 4 | Crates reached only as path dependencies, such as `crates/nu-glob`, and two `fuzz` crates |
| pydantic, `/pydantic-core/` | 1 | 0 | |

#### The examples

The examples gave no false positive.

An end-to-end run dropped a finding in a `go.mod`, a `Cargo.toml`, and two
`.csproj` files, one with an XML declaration, with a ForePass comment at the
top of each, and one in a `package.json` with a suppression in
`forepass.toml`.

#### The review

A review of the finished check found these faults, now fixed:

- An entry that names a folder with no manifest of its own matched nothing,
  such as `/backend` with only `backend/requirements/base.txt`. Each folder
  above a file can now be named.
- A Gradle build file that names only projects and catalog aliases, such as
  `api(libs.guava)`, counted as a manifest. It has nothing to update, so a
  build file now counts only when it pins a version. This cut Gradle's own
  repository from 275 findings to 13.
- A text file with prose in a `requirements` folder counted as a manifest. A
  requirement file now needs a line that names a package.
- The uv parser drops a workspace member that matches `exclude`. The check
  now does too.
- A finding in a `.csproj` landed on line 1, the XML declaration, where no
  comment can sit above it. It now lands on the root element.

Ruby 2.6's `File.fnmatch` with `FNM_PATHNAME` agreed with the check's glob
on nine cases: a leading dot, `**/` at zero and two levels, a trailing `**`,
and `*` across a slash.

bat gave three notes, for `docker`, `pip`, and `gomod`. Each comes from the
syntax-test samples under `tests/syntax-tests` and `assets/syntaxes`, which
Dependabot does not update either. A `tests` folder can hold real manifests,
such as `tests/requirements.txt`, so the fixture rule does not cover it.

Each table above counts the findings when its ecosystem was added. Later
ecosystems added notes, such as one for `docker-compose` in backstage.

The semantic-kernel and aspire rows first said 15 and 275. The summary that
counted them cut each path at 110 characters, so a long `.csproj` path lost
the extension that marked it as NuGet. The check reported 35 and 301.

#### Thinly watched ecosystems

Task #465 turns an ecosystem whose entries watch only a small share of its
folders into one note, as #453 did for an ecosystem with no entry. The share
of folders watched, per ecosystem with an entry, across the runs above:

| Target | Ecosystem | Folders | Unwatched | Watched share | Result |
|---|---|---|---|---|---|
| aspire | nuget | 301 | 301 | 0.00 | One note |
| aspire | npm | 117 | 114 | 0.03 | One note |
| gradle | gradle | 12 | 11 | 0.08 | Warnings, under 20 |
| terraform | gomod | 11 | 10 | 0.09 | Warnings, under 20 |
| semantic-kernel | pip | 7 | 6 | 0.14 | Warnings, under 20 |
| cli | gomod | 4 | 3 | 0.25 | Warnings, under 20 |
| superset | pip | 7 | 4 | 0.43 | Warnings, under 20 |
| Polly | nuget | 19 | 8 | 0.58 | Warnings |
| semantic-kernel | nuget | 139 | 35 | 0.75 | Warnings |
| nushell | cargo | 48 | 4 | 0.92 | Warnings |

A first cut took five unwatched folders as the floor. It turned gradle,
terraform, and semantic-kernel `pip` into notes. Reading their folders showed
that no other tool updates them, so the note's premise failed:

- terraform's 10 are separate Go modules of state backends, and true gaps.
- gradle's 11 are 8 performance test templates, a catalog, and two build
  files.
- semantic-kernel's 6 are sample demos.

Each repository's entry names its main folder, and the rest is either a true
gap or a sample. A reader can work through 6 to 11 warnings, and each one
shows where its gap is. So the floor is now 20, inside the gap between 11
and 114 unwatched folders. The share cut is a quarter. Both are judgments,
since no run sits between 11 and 114 unwatched folders, or between 0.14 and
0.58 watched with 20 or more unwatched. The lower choice won each time:
collapsing too much hides true warnings, while collapsing too little costs
only noise.

Under the default, aspire went from 415 warnings to 2 notes, and no other
run changed. The setting `dependabot_thin_coverage = "each"` reports each
folder.

An entry's `exclude-paths` reaches only folders below its own, in Dependabot
and in the check, so it cannot leave out a sibling folder. An end-to-end run
dropped the note with a ForePass comment above `updates:`, and with a
suppression for the rule and the Dependabot file.

### The Maven build check

Task #463 built the Maven build check on 20 December 2026. It reads poms,
settings files, `.mvn/extensions.xml`, the Maven wrapper's properties, and
build scripts, inside ForePass. The source of Maven 3.10.3, Maven Resolver
2.0.27 and 1.9.27, Maven Wagon 3.5.3, and Maven Wrapper 3.3.4 settled these
points:

- The plugin rule copies `checkPluginVersions` of Maven's model builder. A
  plugin needs a version from some pom of its lineage, in `<plugins>` or
  `<pluginManagement>`. The super POM of Maven 3.10 manages no plugin.
- `[1.0]` is one exact version in the resolver's `GenericVersionRange`. A
  prefix such as `[1.*]`, or a list with a comma, is a range.
- Maven's mirror selector counts `localhost` and `127.0.0.1` as local, and
  its HTTP blocker, `maven-default-http-blocker`, leaves them alone.
- The resolver's TLS switch is `aether.connector.https.securityMode` in
  resolver 1.9, which Maven 3.9 ships, and `aether.transport.https.securityMode`
  in resolver 2, which Maven 3.10 ships. Its configuration comes from the
  properties of settings profiles, system properties, and `-D` options, never
  from a pom. Wagon reads its three TLS switches as system properties.
- The wrapper plugin writes `distributionSha256Sum` only when the user passes
  one.

Maven 3.10.0 on the host was the oracle. On a planted three-level project, it
warned about three plugins and one `LATEST` dependency. The check gave the
same four findings, at the same files and lines.

| Target | Poms read | Findings | Notes |
|---|---|---|---|
| Keycloak 26.8.3 | 189 | 10 | 1 plugin without a version. 8 extension notes. 1 wrapper note |
| Keycloak quickstarts | 20 | 2 | 2 plugins without a version. One module imports a Spring Boot BOM, which manages no plugin |
| Two public Keycloak extensions | 2 | 1 | A dependency with the range `[0.66,)` |
| Maven 3.10.3 | 17 | 0 | It skipped 381 Maven files in test fixtures, which held 266 findings |
| Maven Wagon 3.5.3 | 18 | 0 | Its 4 TLS findings were test system properties in poms, which led to the pom skip |
| Maven Resolver 2.0.27, Maven Wrapper 3.3.4, Velocity, Velocity Tools | 49 | 0 | |
| Maven Surefire and Maven Resolver, default branches at a `-SNAPSHOT` version | 48 | 0 | 109 sibling or snapshot versions of their own modules, each left out |
| spring-petclinic, a parent from a repository | 1 | 1 | A wrapper note. The plugin rule skipped the pom |
| scoold, a public Velocity application | 1 | 1 | A build extension note |
| Apache Commons Lang, a snapshot version | 1 | 0 | |

The sample identity provider gave no false positive.

Each of the 3 plugin findings was checked by hand. No pom of its chain names
the plugin with a version, in its build or in a profile. Maven was not run in
these clones, because a build extension runs code.

Maven 3.10.0 with `-Pextra` warned about a versionless plugin in the profile
`extra`, and without it did not. So Maven checks the plugins of active
profiles. ForePass cannot tell which profiles are active, so a version in any
profile counts, and the plugins of a profile that is active by default are
checked.

Eight faults came out of these runs and the review, and are fixed:

- Maven's own source holds 266 findings in test fixtures, poms that test
  ranges, plain HTTP, and plugin rules on purpose. The check now skips
  `src/test` and `src/it`, which Maven's standard layout keeps for fixtures.
- Maven's default `settings.xml` holds the HTTP blocker, a blocked mirror at
  `http://0.0.0.0/`. A blocked mirror downloads nothing, so it is exempt.
- Wagon's poms pass TLS switches to the system properties of their tests. A
  pom's properties reach neither the resolver nor a system property, so the
  TLS rule now skips poms.
- Wagon reads its switches with `System.getProperty`, and only `-D` options
  become system properties. In a settings file, the TLS rule now reports only
  the resolver's switch.
- One Keycloak pom declares an extension plugin twice, in
  `<pluginManagement>` and in `<plugins>`. It now gets one note.
- The plugin rule read no profile. It now counts a version in any profile,
  which left out 4 findings, and checks a profile that is active by default.
- Maven merges settings mirrors by id. A mirror named
  `maven-default-http-blocker` that blocks a pattern other than
  `external:http:*` replaces Maven's blocker, and is now reported.
- A sibling written as `${project.groupId}` was not known as the target's
  own module. The rule now resolves a groupId and an artifactId through the
  pom's properties.

Dependency-Check needs the NVD data. A download needs the network, and the NVD
asks for an API key. osv-scanner needs the OSV data. Both follow the network
grant of issue #98.

Task #472 ships osv-scanner with the grant `osv = "download"`. A spike on 24
December 2026 found that offline osv-scanner 2.7.1 reads only the direct
dependencies of a `pom.xml`. It drops a dependency whose version a BOM
manages, and it resolves no transitive dependency. So the Java build now lists
each module's dependencies with their scopes, through `dependency:list`, and the
runner passes those versions too. On a planted module, this found a transitive
snakeyaml and a jackson-databind from a BOM, which the `pom.xml` alone missed.

The same work found that the Java build's flag `-Dmdep.includeScope` had no
effect. The dependency plugin 3.11.0 reads the property `includeScope`. So the
classpath of the Java build holds every scope, test included, and the `provided`
question above is moot for osv-scanner. ForePass reports a test dependency too,
and its message names the scope.

Task #458 ships Dependency-Check 13.1.0 with its own grant, `nvd = "download"`.
The user chose on 24 December 2026 a self-built image, and the Dependency-Check
project's mirror as the default source. The command line reads jars, so the
runner scans the jars on each resolved module's classpath. That classpath holds
every scope, so the `provided` question is moot here too. The runner also scans
the jar, war, ear, and aar files of the target. A spike found three hazards:

- A scan on a read-only data folder waits without end for a write lock.
- A refresh that stops leaves a lock file, and a later scan then waits without
  end. It also leaves a partial database that looks whole.
- The scan sends a usage report to `scarf.sh` unless `DO_NOT_TRACK` is set.

So the refresh runs on a staging copy, and only a refresh that finishes
replaces the data. The scan runs on a copy of the database file alone, with a
timeout, and the image sets `DO_NOT_TRACK`.

The runs on public code show the noise. On a planted Spring Boot 2.5.0
module, Dependency-Check gave 396 findings.

Each of six Spring Framework jars
got the same 48 CVEs of the NVD product `vmware:spring_framework`. `log4j-api`
got three CVEs of the product `apache:log4j`. Only CVE-2026-49844 concerns the
Log4j API. The others concern the Log4j 1 bridge and a TLS host name check.
On Commons Compress and json-sanitizer, both tools found nothing.

On Scoold, osv-scanner found a
transitive Tomcat CVE, CVE-2026-118028, of CVSS score 9.1. Dependency-Check
matched the jar to `apache:tomcat` 11.0.27, with the highest confidence, and
found nothing. The NVD record of that CVE awaits analysis, and names no
product. So the two tools miss different advisories, and the merged view joins
them only on the same CVE of the same package version.

The noise decided the level. The user chose on 24 December 2026 that a
Dependency-Check finding is a warning, unless the CISA catalog lists its CVE.
When osv-scanner reports the same CVE, its finding gives the merged row its
level. The setting `dependency_check_level = "score"` brings back an error at a
CVSS score of 7.0. The source `nvd-feeds` worked on a second try. The first
download timed out on a file of the NVD, as the project's documentation warns.

## FreeMarker templates

### How Keycloak sets up FreeMarker

Keycloak 26.8.3 builds its FreeMarker configuration in
`DefaultFreeMarkerProvider`. It uses `Configuration.VERSION_2_3_32`, the HTML
output format for each `.ftl` file, and
`TemplateClassResolver.ALLOWS_NOTHING_RESOLVER`. Its `pom.xml` pins FreeMarker
2.3.35. The HTML output format escapes each value, so `?no_esc` is the way out
of escaping. In Keycloak's `base` and `keycloak.v2` login themes, each of the
34 uses of `?no_esc` follows a call of `kcSanitize`.

### Parse results

FreeMarker 2.3.35 parsed each file twice: with the default settings, and with
Keycloak's settings.

| File | Default settings | Keycloak's settings |
|---|---|---|
| Planted: `${x?no_esc}` | Parse error | Parses |
| Planted: `${kcSanitize(msg("a"))?no_esc}` | Parse error | Parses |
| Planted: `<#if>` with no `</#if>` | Parse error, line 2 | Parse error, line 2 |
| Planted: `<#noautoesc>`, `?interpret`, `?eval`, and `?new` | Parses | Parses |
| A template that uses `?no_esc`, as Keycloak's own themes do | Parse error, at `?no_esc` | Parses |

So the check must parse with the output format that the application sets. A
Keycloak theme is a folder with a `theme.properties` file. FreeMarker treats
`.ftlh` as HTML and `.ftlx` as XML, but only when the application sets its
"incompatible improvements" to 2.3.24 or later. A test showed this at 2.3.32,
Keycloak's value, and not at 2.3.0.

### Checks

| Check | Category | How |
|---|---|---|
| Syntax error | 19 | The parse |
| `?no_esc` on a value that does not pass through `kcSanitize` | 1 | A pattern check on the template text |
| `<#noautoesc>`, or an `output_format` that turns escaping off | 1 | A pattern check |
| `?interpret`, `?eval`, `?new`, or `?api` | 1 | A pattern check. Keycloak's resolver blocks `?new` when the page renders, but other applications may not |
| A message key that no bundle of the theme or its parents defines | 19 | A custom check. It needs the message bundles of the Keycloak version in use, which are not in the target |
| `msg("key")!"fallback"`, whose fallback never shows | 19 | A pattern check. Keycloak's `msg` returns the key itself when the key is missing, in `MessageFormatterMethod`, so `!` never applies |

The pattern checks read the template text. FreeMarker's parse tree is not a
public API, so ForePass does not walk it as it walks a Jinja tree.

Task #454 built the pattern checks and the message key check in-process. Its
runs changed three rules:

- Keycloak's own templates turn escaping off on purpose in two ways. Its text
  emails set the `plainText` output format, and its login pages switch to the
  `JavaScript` format inside `<script>` blocks, where its strings go through
  `?c`. So a `plainText` or `undefined` format counts only in a template that
  writes HTML, and only when its block writes a value outside an `<#assign>`
  capture. The `JavaScript`, `JSON`, and `CSS` formats do not count.
- `advancedMsg` also never returns a missing value, so the default rule reads
  it too.
- Keycloak adds the `theme-resources/messages` bundles of each provider to
  every theme, in `DefaultThemeManager`. A realm's localization texts add keys
  too. So the key check reads both, and a realm export in the target.

The message keys of Keycloak's built-in themes are pinned, with the parent and
the import of each theme. The admin console's `keycloak.v2` theme is pinned
without its 4,270 keys, which serve its React code.

The keys change between releases: Keycloak 26.8.3 adds 30 keys to the `base`
login theme that 26.6.4 does not have. So when the target names Keycloak versions and none
is the pinned release, a missing key is a note that names those versions.

The first pattern scan read the whole file, so inline JavaScript such as
`t ? new Date(t) : null` read as `?new`. The check now reads only the
FreeMarker code: interpolations and tags.

The runs:

- The Keycloak 26.8.3 source, 139 templates: three findings, all true. The
  `keycloak.v2` login theme names the key `languages`, which no bundle
  defines, so a select box shows "languages" as its label. Two
  `advancedMsg(...)!` defaults never apply. After the theme folder fix of the
  parse, below, the same 139 templates give six findings: the `base` login
  theme has the same three.
- The Keycloak quickstarts: none.
- A public extension: one key that its bundle defines only with a prefix.
- The sample identity provider: no false positive.

#### The parse

The parse came on 21 December 2026. It needs Java and FreeMarker, not the
target's build, so it runs in its own image on the approved Temurin base. The
image checks FreeMarker 2.3.35 against its SHA-256 and against Daniel Dekany's
signature, whose key is in Apache's FreeMarker `KEYS` file. A small Java
program constructs each `Template` from its text, which parses it, and renders
nothing. A parse loads no imported template.

The parse uses the output format of Q16. A template of a Keycloak theme is
HTML. FreeMarker's rule applies to `.ftlh` and `.ftlx`. The setting
`freemarker_output_format` names the format of another `.ftl`. Its default,
"auto", parses with FreeMarker's default format and then as HTML. The run
names each template that needed HTML.

The first run on Keycloak's source named 36 of its own templates as outside a
Keycloak theme. Keycloak's `base` email, login, and account themes have no
`theme.properties` in `themes/src/main/resources`. Its `keycloak-themes.json`
names them. A second folder, `resources-community`, holds a
`theme.properties` for the same themes. The context kept one folder for each
theme name and type, so it lost the second folder.

The context now keeps each folder. It joins the keys of two folders of one
theme only within one module, because `resources` and `resources-community`
go into one jar. Two modules may never be deployed together. The FreeMarker
pattern check uses the same context. So it found three more true defects in
the `base` login theme. The theme names the key `languages`, which no bundle
defines, and has two `advancedMsg(...)!` defaults.

| Target | Templates | Syntax errors |
|---|---|---|
| Planted: an unclosed `#if` in a theme, an unclosed `#list`, and `?no_esc` in a plain `.ftl` | 4 | 2. The plain `.ftl` parses as HTML under "auto", and fails under "undefined" |
| Keycloak 26.8.3, its whole tree | 139 | 0 |
| keycloak-quickstarts | 4 | 0 |
| Apache OFBiz, a public application that sets no output format | 149 | 0. Each parsed in "undefined" |
| FreeMarker 2.3.35's own templates | 199 | 1, a planted error of its exception tests, `${%@#$test}`. Four test files are not UTF-8 by design, so the parse skipped them |

The examples gave no false positive. After the theme fix, the pattern check
gave the same results on the quickstarts, the public extension, and the sample
identity provider. On OFBiz it gave none.

A planted square-bracket template with no `[#ftl]` header parsed as text, so
an unclosed `[#if]` gave no error. With the header, the parse found it. An
application can set the square-bracket syntax in its configuration, which the
parse does not read. The docs say so. The data
model names, such as `msg`, `url`, and `realm`, come from the application. So
the Jinja check for unknown names does not carry over.

Find Security Bugs checks the other side: Java code that builds a FreeMarker or
Velocity template from input, row T01-27.

## Velocity templates

Velocity 2.5 parsed six planted files:

| File | Result |
|---|---|
| `#if` with no `#end` | Parse error at the end of the file |
| An extra `#end` | Parse error, line 4 |
| `#set($x = )` | Parse error, line 1 |
| `${x` with no closing brace | Parse error, line 3 |
| A call of a macro that no file defines, `#evaluate($input)`, and `$class.forName(...)` | Parses |
| A valid `#if`, `#{else}`, `#end` | Parses |

A parse finds syntax errors only. Velocity's parse tree is a public API, in
`org.apache.velocity.runtime.parser.node`, so a walk can add three checks:

| Check | Category |
|---|---|
| A call of a macro that no file defines. A setting lists the application's own macro libraries, as `template_tags` does | 19 |
| `#evaluate` on a value | 1 |
| A reference to `$class` or to a reflection method | 1 |

Velocity does not escape HTML by default. A check of each unescaped reference
in an HTML template would report nearly every line. Q17 asked the user, who
chose V2 on 19 December 2026: the rule is there, behind a setting that is off
by default.

### Built checks

On 20 December 2026, Task #455 built the checks that need no Java. The runner
reads each `.vm` and `.vtl` file as text, after the grammar of Velocity 2.5.
The parse and the walk of the parse tree wait for the Java build stage (#447),
so #455 stays open.

| Rule | Category | What it reports |
|---|---|---|
| `velocity-template.undefined-macro` | 19 | `#name(...)`, `#{name}(...)`, or `#@name`, where no template defines the macro |
| `velocity-template.evaluate-value` | 1 | `#evaluate`, `$render.eval`, or `$render.recurse` on anything other than a fixed string |
| `velocity-template.reflection` | 1 | A member of `$class`, `.class`, `.getClass()`, `.forName(...)`, and the methods that read classes |
| `velocity-template.unescaped-reference` | 1 | A written reference without an escaping method, in the templates that `velocity_html_templates` names |

The source of Velocity 2.5 and Velocity Tools 3.2 settled five points:

- Velocity writes a call of an unknown macro as plain text. Strict mode fails
  it only when a `)` or a `#end` ends the call, so `#E0E0E0` stays text. The
  rule reports a call with parentheses, or a block call, for the same reason.
- The default introspector is `UberspectImpl`, which has no restriction. The
  restricted classes in `velocity.properties` apply only with
  `SecureUberspector`. So `$x.class.forName(...)` works on a default engine.
- The Velocity Tools keys are `esc` for the `EscapeTool` and `class` for the
  `ClassTool`. `$esc.d` and its kin each write one fixed character.
- The Velocity Tools `RenderTool`, `$render`, runs its argument as a template,
  as `#evaluate` does.
- AWS AppSync adds `#return` to its resolver templates. Velocity has no such
  directive. The rule knows it in a `.vtl` file, or in a file that uses
  `$util`, `$ctx`, or `$context`. This is a guess, and its only cost is a
  missed misspelled call.
- A render settled the introspector question. On a default engine,
  `$s.getClass().forName('java.lang.Runtime').getName()` wrote
  `java.lang.Runtime`. With `SecureUberspector`, it wrote the expression as
  text.

Three settings describe a target's templates: `velocity_macros`,
`velocity_escapers`, and `velocity_html_templates`.

### Runs

The checks ran on 271 public templates: the source trees of Velocity 2.5 and
Velocity Tools 3.2, and the 74 `.vtl` files of one public AppSync repository.

| Rule | Findings | Result |
|---|---|---|
| Undefined macro | 3 | True. Each is an engine test file that says "no macro definition" above the call |
| Evaluate | 21 | True. Five are engine tests. Sixteen are the Tools showcase, whose demos build a template from request values and run it with `$render.eval` |
| Reflection | 12 | True by the rule. Each reads `.class` or calls the `ClassTool` |
| Unescaped reference, with every file named as HTML | 906 | Expected. The rule is off by default for this reason |

The first run gave 459 unescaped references in the Tools showcase. The
`EscapeTool` constants, such as `${esc.d}`, made 162 of them, and the rule now
accepts these. The first AppSync run reported `#return` in a file with neither
`$util` nor `$ctx`, so the rule now knows `#return` in each `.vtl` file.

The corpus holds no ordinary application. So the checks also ran on two public
web applications, a question and answer site with 28 templates and a wiki and
test server with 61:

| Application | First run | Cause | After the fix |
|---|---|---|---|
| Question and answer site | 2 evaluate findings | Each runs a macro that a request parameter picks, through an allow list in the Java code. True by the rule, and guarded where the template check cannot see | 2 |
| Wiki and test server | 90 undefined macro findings | `#escape` and `#traverse` are custom directives, Java classes that the application loads | 0 |

So the runner now reads the custom directives of the target's Java code: a
class in a file that imports `org.apache.velocity.runtime.directive`, whose
`getName()` returns a string. With every template of the first application
named as HTML, the unescaped rule gave 1,698 findings. That application sets
Velocity's `EscapeHtmlReference` for the whole engine, so the runner's note now
names the file that sets it.

A review found three more faults, now fixed:

- `#set($a = $)` raised an error. A cut of each corpus file at about 80
  places, 21,324 runs in all, then raised none.
- A `$class` that the template binds itself, such as a CSS class name, was
  reported as the `ClassTool`. A bare `$class` was reported too, though it
  only writes text.
- Each unclosed `(` read to the end of the file, so 96 KB of them took 97
  seconds. The scanner now remembers the close of each bracket, and 2 MB of
  them takes under two seconds.

A second review led to two more checks:

- A render showed that Velocity reads `$s.Class.name` as `getClass()`, so a
  property's first letter may be either case. The rule now matches `.Class`
  and `.ClassLoader` too, and a reflection method only when it is called.
- The `ClassTool` loads any class by name, and its `type` gives the Class
  object. `SecureUberspector` blocks calls on that Class object, but not the
  tool's own methods. So its finding names another fix: take the tool out of
  the toolbox.

The runs above judged each finding. A recall check then looked for misses.
In the 360 files, 43 lines hold `.class`, `.getClass`, `.forName`, and their
kin, `#evaluate`, `$render.eval`, or a member of `$class`. 35 have a finding.
The other 8 are fixed strings, a comment, and text that the Tools showcase
writes with `${esc.d}` in place of a live `$`.

### Comparison with the parser

Velocity 2.5 parsed the same 271 files on the host. Five failed, each an
engine test of a syntax error. For the other 266, a small Java program listed
each directive, each macro call, and each written reference with its line.
The ForePass scanner agreed on 2,115 of Velocity's 2,123 items. The
comparison covers directive names and the roots of written references. It does
not cover member chains or the references inside arguments, which the
reflection and evaluate rules read. The recall check above covers those.

The comparison found two faults, which are fixed:

- A `##` inside a string of a directive is part of the string. The scanner had
  read it as a comment, so `#set($c = "##test")` hid the next six references.
- A `(` that never closes is text. The scanner had read the rest of the file
  as arguments.

Three engine tests of escapes and broken syntax still differ:

- Seven items are Velocity's old escape of a quiet reference, such as
  `$\!foo`. Velocity writes it as text, and so does the scanner, which lists
  no reference there.
- `$provider{.Title` gives Velocity one more reference than the scanner.
- `#\$${foo1}` gives the scanner one reference that Velocity does not list.

### The parse, with Task #455

Task #455 parses each template with Velocity 2.5 on 21 December 2026, in the
image `forepass/velocity:2.5`. The image checks each of its three jars by
SHA-256 and by a PGP signature:

| Jar | Signer | Where the key comes from |
|---|---|---|
| Velocity 2.5 | Claude Brisson | Apache Velocity's KEYS file |
| commons-lang3 3.20.0 | Gary Gregory | Apache Commons' KEYS file |
| slf4j-api 2.0.20 | Ceki Gülcü | keys.openpgp.org, which lists only a confirmed address. The same key signed slf4j-api 2.0.17 |

The parse uses a new engine for each template. It registers a stub directive
for each custom directive that the target's Java code defines, with its type.
A block directive needs its stub, or its `#end` is a syntax error. FitNesse
showed this: its 61 templates gave two errors without the stubs and none with
them. Velocity's own source defines the built-in directives as Java classes,
so they keep Velocity's own classes. A stub of `#foreach` loses its `#else`,
which gave three false errors before the fix.

Q23 asked whether the walk of Velocity's tree should run the four rules too. A
walk program printed each directive and reference of the tree, and the four
rules ran on it. The run covered the eight public trees and 28 planted
templates, with the HTML rule enabled and disabled:

| Measure | Result |
|---|---|
| Templates that Velocity parsed | 423: 395 public and 28 planted |
| Findings of both | 60 with the HTML rule disabled, and 3,501 with it enabled |
| Findings of the walk only | 0, in both modes |
| Findings of the scanner only | 2, each a reference in a double-quoted string |

Velocity parses a double-quoted string only when it initializes the template,
so the walk cannot see inside it. The first walk run had 9 findings of its
own, and each was a fault of the walk program. It read a hyphen as part of a
name, and missed the old `$\!foo` escape. So the parse ships without the
walk, and reports only the syntax error.

The syntax errors of the public trees:

- Velocity's source: one, `parseexception/badtemplate.vm`, which its tests
  plant
- One public AppSync repository: four `.vtl` files with a placeholder that
  the Serverless Framework's AppSync plugin replaces, such as
  `${UsersTable}`. The setting `velocity_substituted_templates` makes them
  notes. The finding names the setting for a lexical error on a line with
  a placeholder straight after a dot.
- Velocity Tools, Maven Surefire, Maven Resolver, Commons Lang, FitNesse, and
  Scoold: none

## Template accessibility, with Task #462

Q22 left a code check of the template text for rows T18-04 and T18-06 to a
later Task, after a noise run. The checks follow the rules of axe-core 4.14.1,
read from its source at the tag `v4.14.1`:

| axe-core rule | Elements | Passes with |
|---|---|---|
| `image-alt` | `img` | An `alt` attribute, `aria-label`, `aria-labelledby`, a title that is not empty, or a presentational role |
| `input-image-alt` | `input[type="image"]` | Alternative text that is not empty, `aria-label`, `aria-labelledby`, a title, or a label |
| `area-alt` | `map area[href]` | Alternative text that is not empty, `aria-label`, `aria-labelledby`, or a title |
| `label` | `input`, `textarea` | A wrapping label, a label whose `for` is the `id`, `aria-label`, `aria-labelledby`, a title, a placeholder, or a presentational role |
| `select-name` | `select` | The same as `label`, without the placeholder |

The function `labelMatches` of axe-core omits an `input` of type
`hidden`, `image`, `button`, `submit`, or `reset`.

A prototype read the public trees on disk. A tag that template code changes
gave no finding:

| Tree | Templates | With an image or a form field | Findings |
|---|---|---|---|
| Keycloak 26.8.3 themes | 124 | 52 | 6: 2 images, 4 fields |
| Apache OFBiz | 149 | 59 | 140: 2 images, 138 fields |
| Velocity's engine tests, Velocity Tools examples, FitNesse, Scoold, and Maven Surefire | 303 | 51 | 67: 6 images, 61 fields |

A hand review of about 20 findings, across the three rows, found two false
findings. In both, an unquoted value read an FTL directive as text, and the
parser now skips such a tag. The prototype also skips a tag with a Velocity
macro call, since the call can write any attribute. That dropped three
findings of the Velocity trees, which axe-core would report. The counts above
are after both changes. In each finding that the review kept, axe-core fails
the tag as written:

- Keycloak's `keycloak.v2` theme labels two fields of `login-config-totp.ftl`
  with `for="form-vertical-name"`. The fields have the ids `totp` and
  `userLabel`, so neither label names its field.
- Keycloak's `login-oauth-grant.ftl` shows the client's logo without `alt`.
- OFBiz and the Velocity trees put the label text in a table cell or a `label`
  beside the field, with no `for` and no `id`.

A field in a macro body can get its label from the macro's caller. OFBiz's
`TempExprMacros.ftl` is one such case, and its caller, `TempExprMaint.ftl`,
adds no label. A macro that writes the label in another file gives a false
finding. Keycloak's `<@field.group>` is an example, and the page of the check
names it. The user chose on 23 December 2026 to ship both checks, on by
default, in the FreeMarker and Velocity template checks. The setting
`template_accessibility` disables them.

## Java properties files

Keycloak formats each message with `java.text.MessageFormat`, in
`MessageFormatterMethod`. In `MessageFormat`, a single `'` starts quoted text,
so `don't` shows as `dont`. Keycloak's own English login bundle writes `''` 11
times.

| Check | Category | Tool |
|---|---|---|
| A single `'` in a message bundle that `MessageFormat` reads | 19 | A custom check |
| A key defined twice in one file | 19 | A custom check. Checkstyle's `UniqueProperties` also finds it |
| A key in the default bundle that a locale bundle lacks | 19 | A custom check. Checkstyle's `Translation` also finds it |
| A `\u` escape that is not four hex digits | 19 | A custom check. Java rejects the file |
| A `parent` or `import` in `theme.properties` that names no theme | 19 | A custom check |

## META-INF/services registrations

Each file names an interface, and each line names a class that implements it.

| Check | Category | How |
|---|---|---|
| A line that names no class in the source or the classpath | 19 | A custom check |
| A class that does not implement the interface that the file names | 19, row T19-03 | A custom check on the class files of the build. It fails when Keycloak loads the provider, as the other registration checks do, so it joined row T19-03 and not category 5 |
| A Keycloak provider factory in the source with no line in any file | 19 | A custom check |

Task #452 built three of these checks and the scope check on 19 December
2026, without a build. These facts of the primary sources shaped them:

- Java's `ServiceLoader` documentation lists why a line fails: a class that
  cannot be loaded, is not assignable, or has no public constructor without
  parameters. The provider type must be public and must not be an inner class.
- Keycloak 26.8.3 loads factories in `DefaultProviderLoader`, and neither it,
  `ProviderManager`, nor `KeycloakProcessor` catches the error.
- `ProviderManager` keys each factory by its SPI and its id. Of two factories
  with one id, it keeps one and logs the other at debug level.
- Keycloak's provider guide puts Keycloak dependencies in the `provided`
  scope, and says that provider jars load without isolation.
- `keycloak-spi-bom` and `keycloak-parent` set no scope at 26.8.3.

The noise run on the sample identity provider gave no false positive. A
recall test removed each of its services files in turn, on a copy. Each time,
the check named exactly the factory that the file had registered.

The check also ran on the Keycloak 26.8.3 source: 981 services lines, 8,604
Java files, and 189 `pom.xml` files, in about 9 seconds. The first run gave 51
findings and showed six faults of the check:

- The pinned interfaces came only from Keycloak's services file names. Each
  SPI's `getProviderFactoryClass()` names 9 more, such as
  `ThemeResourceProviderFactory` and the storage factories of clients, roles,
  groups, and client scopes. The list now joins both, 161 interfaces.
- Two factories with one id in two modules were compared, though two jars may
  never be deployed together. The check now compares within one module.
- A factory that declares `order()` overrides another on purpose, as Keycloak's
  guide shows. Such a pair is no longer reported.
- A factory that the code creates with `new`, or that another class extends,
  was reported as unregistered. It is no longer.
- Every `org.keycloak` artifact counted for the scope check, and so did
  Keycloak's own modules. The check now counts the 35 artifacts that the
  server ships, the closure of `keycloak-quarkus-server`, and skips modules of
  Keycloak's own group.
- Arquillian writes `!` lines in its own services files. The line checks now
  read the services files of Keycloak interfaces only.

The final run gave 4 findings. One services line names a class that is not in
the source, `JpaClusterEventStoreProviderFactory`, but no SPI loads its
interface. Two factories of the OID4VC code are neither registered nor created.
One factory is registered in code by Keycloak's build step, with its class
literal, which the check cannot see. That one is the only false positive.

The interface check and the check of a dependency class came on 20 December
2026. They need the build stage (#447), which then compiled the target. The section
on the build stage records them.

## Cloud Run service file

KICS 2.2.3 ran on a copy of the sample's Cloud Run file, offline. It parsed the
file and gave 15 results. Each one is a Kubernetes query, such as a missing
seccomp profile, a missing AppArmor profile, or `NET_RAW` not dropped. KICS has
one Knative query, a missing timeout. In ForePass today, KICS reads Compose
files only.

Cloud Run runs each container in its own sandbox and accepts only some
Kubernetes fields. Before ForePass keeps any KICS query for Cloud Run, a Task
must check each field against Google's reference for the service file. Until
then, the KICS results do not count as Cloud Run coverage.

These checks need custom code:

| Check | Category |
|---|---|
| A bootstrap admin user or password in the environment | 15 |
| The default compute service account, or none named. Row T14-08 holds it, so it is category 14 | 14 |
| A secret given as a plain value, not through `secretKeyRef` | 1 |
| An image not pinned by digest | 2 |
| Public ingress with the invoker check off. An identity provider is public by design, so this is a note | 13 |
| At most one instance, so no failover | 16 |
| `KC_HOSTNAME_STRICT` set to false, `start-dev`, or a `debug` or `trace` log level | 15 |

A service file that `gcloud run services describe` wrote also holds server
fields, such as `uid`, `resourceVersion`, and the creator's address. The check
ignores them.

Task #457 built these checks on 19 December 2026. Two facts of the Keycloak
26.8.3 source shaped them:

- `HostnameV2ProviderFactory` logs "If hostname is specified, hostname-strict
  is effectively ignored". So `hostname-strict` false counts only when no
  hostname is set.
- Keycloak's configuration guide gives the prefix `KCRAW_` beside `KC_`, and
  ranks an argument over a variable. The check reads both prefixes and both
  sources.

The noise run read two sample service files, both written by `gcloud run
services describe`. It gave no false positive. By the public repository
rule, its results are not recorded here.

## Versions

| Tool | Pin today | Newer release, eligible on |
|---|---|---|
| SpotBugs | 4.10.5 | None |
| Find Security Bugs | 1.14.0 | None. Its `pom.xml` builds it against SpotBugs 4.8.6. It loads under 4.10.5, and its patterns fire in the image tests |
| Error Prone | 2.54.0, since #449 | None |
| NullAway | 0.14.4 | None |
| PMD | 7.30.0 | None |
| FreeMarker | 2.3.35 | None |
| Velocity | 2.5 | None |
| Maven, for ForePass's own build under B3 | 3.10.3, which the user approved on 20 December 2026 | None |
| osv-scanner | 2.7.1 | 2.8.0, 24 December 2026 |
| Dependency-Check | 13.1.0, which #458 pins on 24 December 2026 | None |
| PIT | 1.31.0, which #460 pins on 22 December 2026 | 1.31.1, 28 December 2026 |
| Infer | 1.3.0 | None |
| Jazzer | 0.30.0, which #461 pins on 22 December 2026 | None |

Under B3, ForePass's own build needs a JDK image that ForePass pins. The
Docker official image `eclipse-temurin:21-jdk-noble` is a candidate. Its tag
changed on 16 December 2026, so its current digest is eligible on 23 December.
`amazoncorretto:21` changed on 17 December, and `sapmachine:21-jdk-ubuntu` on
16 December.

Eclipse Temurin is a build of OpenJDK, from the Eclipse Adoptium project. The
Docker official image `openjdk` is deprecated. Since July 2022 it gets only
early access builds, such as `29-ea`, and no Java 21 release. Docker's notice
names `amazoncorretto`, `eclipse-temurin`, `ibm-semeru-runtimes`, `ibmjava`,
and `sapmachine` as its replacements. Corretto and SapMachine are OpenJDK
builds too. Semeru uses the OpenJ9 virtual machine, not HotSpot.

## Questions

| # | Question | Options | Proposal |
|---|---|---|---|
| Q12 | Who builds the Java code for the class file tools? | B1, B2, or B3, from the section "The build" | Decided: B3, by the user on 18 December 2026. Decision D42 records it |
| Q13 | Which JDK image does ForePass pin for its own build under B3? | An OpenJDK build from a Docker official image: `eclipse-temurin:21-jdk-noble`, `amazoncorretto:21`, or `sapmachine:21-jdk-ubuntu`. Or the Docker official image `maven`. The image `openjdk` is deprecated | Decided: `eclipse-temurin:21-jdk-noble`, by the user on 19 December 2026. ForePass pins it by digest. On 20 December 2026 the user made an exception to the seven-day rule, and ForePass pinned the digest of 16 December 2026, `sha256:a14f6874e06bff96fbb3eba067a30fdb3581cf6ec59e1666b0e32b8635242138` |
| Q14 | Which Java code tools run? | SpotBugs with Find Security Bugs, Error Prone, PMD's "errorprone", "multithreading", "security", "bestpractices", and "performance" categories, ForePass's Opengrep rules for Java and Keycloak, and Infer | Decided by the user on 19 December 2026: All except Infer. Infer is a Task under Epic #47, category 4. Its main check is for data races, and its release has no Linux build for arm64. Noise is measured on the sample before each Task closes. For PMD, the user chose on 21 December 2026 to run the 63 rules that serve a taxonomy row, with the setting `pmd_extra_rules` for more. See "PMD, with Task #450" |
| Q15 | When does NullAway run? | N1: on when the code has JSpecify or `@Nullable` annotations, off otherwise. N2: a setting that names the packages, off by default | Decided by the user on 19 December 2026: N1, with the setting of N2 to turn it on for unannotated code |
| Q16 | How does the FreeMarker check know the output format? | F1: HTML in a Keycloak theme folder, FreeMarker's own rule for `.ftlh` and `.ftlx`, and a setting for other `.ftl` files. F2: a setting only | Decided by the user on 19 December 2026: F1 |
| Q17 | Does the Velocity check report unescaped references in HTML templates? | V1: no, only syntax errors and the three walk checks. V2: yes, behind a setting that is off by default | Decided by the user on 19 December 2026: V2 |
| Q18 | Where do the Cloud Run, Maven, properties, and services checks live? | C1: ForePass's own code, in-process, as the port check of Compose files does. C2: Opengrep rules where a pattern fits | Decided by the user on 19 December 2026: C1 for the file checks, and C2 for the Java patterns |
| Q19 | Which recent problems should the checks catch? | Decided: the Keycloak disclosures of December 2026 | The section "Keycloak disclosures of December 2026" |
| Q20 | When do the `pom.xml` advisory tools run? | D1: with issue #98, which brings osv-scanner for each ecosystem, then Dependency-Check as its second opinion. D2: Dependency-Check now, for Maven alone | Decided by the user on 19 December 2026: D1. The Keycloak version check ships with the Keycloak checks, because the advisory data misses Keycloak's own CVEs |
| Q21 | When do PIT, Jazzer, and the JaCoCo import come in? | T1: under the Epics of categories 10 and 11, after the build of Q12 ships. T2: now | Decided by the user on 19 December 2026: T1. Each needs a test run or fuzz targets, beyond the build |
| Q22 | Where does accessibility of the theme pages come from? | A1: the live track, with axe-core on the rendered sign-in pages. A2: also a code check of the template text for missing labels and alternative text | Decided by the user on 19 December 2026: A1 now. A2 as a later Task, after a noise run on the sample templates. A2 shipped with #462 on 23 December 2026, after the noise run. See "Template accessibility, with Task #462" |
| Q23 | When the Velocity parse lands, does its tree walk rerun the three walk checks, or does the parse add only the syntax error? | W1: run both and merge, per D40. W2: keep the Python rules and add only the syntax error | Decided by the user on 20 December 2026: W1 if the walk proves more effective. With #447, both run on the public corpus, and the walk stays when it finds what the scanner misses. Settled on 21 December 2026 as W2: the walk found nothing that the scanner missed on 423 parsed templates. See "The parse, with Task #455" |

## Tasks

The user decided each question by 19 December 2026. These Tasks carry the
work:

| Task | Work | Status |
|---|---|---|
| #447 | The Java build stage, per D42 | Shipped, closed on 20 December 2026 |
| #448 | SpotBugs with Find Security Bugs | Shipped, closed on 21 December 2026 |
| #449 | Error Prone and NullAway | Shipped, closed on 21 December 2026 |
| #450 | PMD for Java | Shipped, closed on 21 December 2026 |
| #451 | Opengrep rules for Java and Keycloak | Shipped, closed on 22 December 2026 |
| #452 | Keycloak provider registration checks | Shipped, closed on 20 December 2026 |
| #453 | The Keycloak version check and the Maven file checks | Shipped, closed on 19 December 2026 |
| #454 | FreeMarker template checks | Shipped, closed on 20 December 2026 |
| #455 | Velocity template checks | Shipped, closed on 20 December 2026 |
| #456 | Java properties file checks | Shipped, closed on 19 December 2026 |
| #457 | Cloud Run service file checks | Shipped, closed on 19 December 2026 |
| #458 | Dependency-Check, after #98 | Shipped, closed on 24 December 2026 |
| #459 | Infer, under Epic #47 | Shipped, closed on 22 December 2026 |
| #460 | PIT and JaCoCo | Shipped, closed on 22 December 2026 |
| #461 | Jazzer | Shipped, closed on 23 December 2026 |
| #462 | Template checks for rows T18-04 and T18-06 | Shipped, closed on 23 December 2026 |
| #463 | Maven file checks for versions, plugins, repositories, and extensions | Shipped, closed on 20 December 2026 |
| #464 | Dependabot coverage for more ecosystems | Shipped, closed on 20 December 2026 |

The Tasks found work outside their scope. These Tasks carry it:

| Task | Work |
|---|---|
| #466 | Run the container tests on a separate engine with no file sharing. Shipped for macOS on 26 December 2026, under Feature #478. Task #479 carries a Linux host |
| #467 | A Gradle path for ForePass's own Java build. Shipped, closed on 24 December 2026 |
| #468 | PIT and Jazzer for a target with its own build command. Shipped, closed on 27 December 2026 |
| #469 | Run the code track on a slice of a target. Shipped, closed on 27 December 2026 |
| #470 | An earlier finding that a run did not check is not fixed. Closed on 23 December 2026 |
| #472 | osv-scanner for each ecosystem, under Feature #98, with the database download that the grant allows |
| #471 | Rows T18-04 and T18-06 for the other templates and plain HTML |
| #473 | Category 3 checks for Java code. Shipped, closed on 27 December 2026 |
| #474 | Category 7 checks for Java code. Shipped, closed on 27 December 2026 |
| #475 | Gradle tasks that run `git` in ForePass's own build. Shipped, closed on 26 December 2026 |
| #476 | A newer JDK for ForePass's own Gradle build. Shipped, closed on 26 December 2026 |
| #477 | A name in the network table that is not a grant is an error. Shipped, closed on 26 December 2026 |

One cell of the section "Categories" stays open. Checkstyle and
google-java-format belong to Epic #55. Task #474 surveyed category 7 and
shipped its checks.

## Sources

- The GitHub repositories of each tool, read with `gh` on 18 December 2026
- `maven-metadata.xml` and `.pom` headers on `repo1.maven.org`, read on 18 December 2026
- Keycloak 26.8.3 source: `pom.xml`, `services/src/main/java/org/keycloak/theme/freemarker/DefaultFreeMarkerProvider.java`, `services/src/main/java/org/keycloak/theme/beans/MessageFormatterMethod.java`, and the `base` and `keycloak.v2` login themes
- Keycloak 26.8.3 release notes, and the upstream issues 56243, 56244, and 56248
- Keycloak commit `af9472e` and its change note for CVE-2026-114461, which changes `AuthenticationFlowContext` and `AuthenticationSessionModel`
- Red Hat security data, `access.redhat.com/hydra/rest/securitydata/cve/`, for CVE-2026-127227, CVE-2026-133222, CVE-2026-114461, and five more
- The OSV data, `api.osv.dev`, queried on 18 December 2026
- Find Security Bugs 1.14.0: `findbugs.xml` and `messages.xml` in the plugin jar, and its `pom.xml` on Maven Central
- SpotBugs 4.10.5: `findbugs.xml` and `messages.xml` in `spotbugs.jar`, read on 21 December 2026
- SpotBugs 4.10.5's source jar on Maven Central: `ExitCodes`, `SarifBugReporter`, `NoteSuppressedWarnings`, and
  `TextUICommandLine`, read on 21 December 2026
- The SpotBugs release 4.10.5 on GitHub, with the SHA-256 of each asset, read on 21 December 2026
- Kengo Toda's page `KengoTODA.github.io`, and Apache Groovy's `gradle/verification-metadata.xml`, for the two
  signing keys, read on 21 December 2026
- JEP 486, "Permanently Disable the Security Manager", delivered in Java 24, read on 21 December 2026
- The Java Language Specification, Java SE 21 edition, section 17.5, "final Field Semantics", read on 21 December 2026
- The Java SE 21 API documentation of `List.equals`, read on 21 December 2026
- PMD 7.30.0: `category/java/*.xml` in `pmd-java-7.30.0.jar`
- NullAway: `README.md`
- Infer 1.3.0: the release assets on GitHub, with their SHA-256, read on 22 December 2026
- Infer 1.3.0 in the image: `infer help --list-checkers`, `--list-issue-types`, and `--help-full`
- Infer 1.3.0 source at the tag `v1.3.0`: `Suppressions.ml`, `JsonReports.ml`, `Reporting.ml`, and `RacerDDomain.ml`
- KICS 2.2.3: `assets/queries/knative/` and a run on a copy of a Cloud Run file
