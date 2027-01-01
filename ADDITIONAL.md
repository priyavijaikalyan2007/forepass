<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-FileCopyrightText: 2026 Outcrop Inc, WA, USA. Priya & Vijai Kalyan.
SPDX-License-Identifier: GPL-3.0-or-later
Repository: ForePass
File GUID: 7af57311-9fb9-49bb-9f2f-8c727c8ff8f6
Created: 2026
-->

<!-- AGENT: Local constraints, command boundaries, and the rules this project has made. -->

# ForePass local instructions

Read [the design brief](<specs/design-brief.md>) before any design, research, or implementation task.
Read [the status record](<specs/forepass.status.md>) at the start of each session. Update it at the end of each session.
Put each research document in `specs/research/`. The section "Research plan" in the brief names each document.

Keep business facts in [PROJECT.md](<PROJECT.md>).
Propose reusable lessons for the shared guide that owns the subject.
Record each new project rule in this file when the project makes it.

## Product scope

The guides in `instructions/` govern work in this repository. They are not rules that ForePass enforces on a target.
What ForePass checks in a target comes from `specs/`. Sort each check into universal, which is on by default, or taste, which is off by default.
ForePass never changes a file in the target. It mounts the target read-only and writes only to its own output folder.
ForePass uses no language model at run time. No raw secret appears in a report, a log, or a chat.
Anything that uses the network is opt-in.

A build of a target runs the target's own code, so it needs the user's consent too. The grant `dotnet = "offline"` consents to the .NET build and keeps the network off (#537). A grant of `restore` consents to both.

A target's build switch that keeps a tool's analyzers from running does not apply, since it hides every finding (#541). A target's severity setting applies, even one for a whole category, and the report shows each rule that it lowers or disables as a note.

Write specs about "the user", the person or team that runs ForePass. Do not frame them around "the owner".
When the right behavior is unclear, let the user decide through a setting. Choose a default that respects what the user already wrote.

Run each tool by default, even a slow one. Skipping a tool is the user's choice, through a setting. The user decided this on 22 December 2026, when Infer became on by default.

Run each rule of each tool, as the compiler runs with its warnings on. A tool's authors built each rule for a reason, so keeping a rule off needs a recorded reason. The user decided this on 1 January 2027 (#545).

The rule covers a rule that is off by default. It also covers a rule whose default severity is Hidden, which ForePass reports as a note that a setting can drop. Style and naming rules are taste, so they stay off by default. A rule that its own release marks as disabled or obsolete also stays off.

The rule applies inside each command. A tool that runs the target's tests many times, such as PIT, gets its own command, such as `forepass mutate`, and runs by default there. The user decided this on 22 December 2026. A coverage-guided fuzzer, such as Jazzer, gets `forepass fuzz` by the same rule, which the user chose the same day.

A target's own build command serves each command that needs a build. ForePass sets the variable `FOREPASS_TESTS` to `true` for `forepass mutate` and `forepass fuzz`, and to `false` for `forepass code`. With `true`, the command compiles the tests too, and writes the test-scope classpath to the same classpath file (#468). The command itself runs with no network. So ForePass copies the JUnit jars that the tests lack with its own build image. The grant `maven = "resolve"` or `gradle = "resolve"` allows it.

A slice of `forepass code` is a set of path prefixes, so one unit covers a folder, a file, and a Maven or Gradle module (#469). A run of a slice runs every tool and reads only the slice. The Java build is the exception: it compiles the whole target, since a module of the slice can need one outside it. The Java tools then read each module that holds part of the slice. Each slice keeps its own runs, and a run of the whole target keeps the output folder itself.

A test that needs the network runs only when both FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1 are set, so the default suites stay offline. The PIT and Jazzer tests need it, since no image holds JUnit.

ForePass is generic. Each check comes from the primary sources of the language, framework, or tool it reads, and works on any target.
The user's own repositories, such as the sample application and the sample identity provider, are examples. They are not the set that ForePass is tuned to pass.
Validate each check on public code too, such as a framework's own source and unrelated public projects. The user decided this on 20 December 2026.

Do not narrow a tool's default to what the sample repositories show. Start from the default of the tool's authors.
Remove a false positive only with an entry that an API's contract or source supports, and cite the source. Add a setting for more entries. The user decided this on 21 December 2026.

A run that finds no new high finding, but whose needed check did not complete, exits with status 3 (#503). The user chose this on 29 December 2026, to match `forepass tools check`.

A check did not complete when its tool failed or its output did not parse. It also did not complete when its tool could not read some files, or when its image is missing.

A skip does not count when the check has nothing to read. A skip also does not count when the check waits for the user's settings.
Such settings are a network grant, `infer = false`, a schema order for plpgsql_check, and a build for Java code with no build file.
A check whose settings are wrong still counts. Claude chose this split on 29 December 2026, from the words of #503.

In `forepass mutate` and `forepass fuzz`, a check that waits for the user's settings counts too. The command names the one check that the user asked for.

A check that waits for a setting that the user has not written gives exit status 4 (#518). Examples are a missing network grant, a missing schema order, and Java code with no build.
The user chose status 4 and a setting on 29 December 2026. The setting `unconfigured_checks` takes "exit-4", the strict default, or "exit-0".

A status 1 comes before 3, and 3 comes before 4. The setting does not change `forepass mutate` or `forepass fuzz`, which keep status 3.

A check that the user disabled in writing does not wait, so it gives no status 4. Examples are `infer = false`, `plpgsql_check = false`, `java_build = false`, and a grant of "none".
Claude chose this split on 29 December 2026, since the user's rule is that a default respects what the user wrote.

Each converter tells valid empty output from output that does not parse. Only a tool whose clean output is empty, such as TruffleHog, may write nothing.
A runner keeps the valid findings of a partial run and names each file that it could not check.

No report copies a tool's own error text or output, since it can quote the target (#513). A report names the tool, the step that failed, the exit status, and what to do next.
A report may name a plain value only where a strict pattern matches it. Examples are a Maven goal, a Gradle task, an exception's class, and a file of the target with a line.
A test plants a private marker in each runner's output and finds it in no file of the run. A source test allows each read of standard error only in a reviewed form.

A baseline store may be a local path, an HTTPS address, an S3 or GCS bucket, or a local Git reference (#286).
ForePass reads a public or pre-signed HTTPS address with its own fetcher, so it touches no cloud credentials there.
For a private bucket, ForePass runs the cloud's own command-line tool in a pinned image, with the user's credentials mounted read-only.

A Git reference names a ref of a local repository, and ForePass reads it with `git show`. ForePass fetches no ref, so the user's job fetches it first.
Each remote location needs a network grant in `forepass.toml`, and ForePass never writes to the store. The user decided this on 30 December 2026.

For a bucket, ForePass mounts the cloud tool's standard folder read-only: `~/.aws` or `~/.config/gcloud`. The container copies it into its own memory, since each tool writes caches, so the user's files never change.
ForePass also passes the standard credential variables by name and never by value. They are `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_PROFILE`, and `AWS_REGION`.

`GOOGLE_APPLICATION_CREDENTIALS` names a key file, which ForePass mounts read-only. The target's `forepass.toml` never names a credential or a path to one. The user decided this on 30 December 2026 (#528).

The fixture corpus gives each rule that runs on C#, TypeScript, or Python a defective case and a clean case.
That covers each detector of TruffleHog, gitleaks, and detect-secrets too. The user decided this on 31 December 2026 (#297).
A setting of the corpus run chooses `full`, each case, or `common`, the cases of common providers, for a shorter run. The default is `full`.

Push protection is on for the repository. So a secret case builds its value when the test runs, and no file of the repository holds one.

A rule that the pinned tool cannot report gets no defective case. `corpus/exemptions.toml` names it, with the tool version and the evidence: the tool's source at the pinned tag, and the runs that found nothing. An exemption holds only while `tools.lock` pins that version, so an upgrade checks the rule again. A secret detector gets one only when the tool's source shows that no value can pass. A miss there almost always means that the generated value is wrong. Claude decided this on 31 December 2026 (#300).

A corpus run reads the rules of a secret scanner from its pinned image when the scanner holds them, as gitleaks does. ForePass then copies nothing of the scanner.

TruffleHog's binary cannot list its detectors, so `corpus/trufflehog-detectors.toml` lists them. `scripts/corpus_trufflehog_table.py` derives the table from TruffleHog's source at the pinned tag. The table keeps TruffleHog's license, AGPL-3.0, with its text beside it, and THIRD_PARTY_NOTICES.md names it. Each other ForePass file stays GPL-3.0-or-later. The user chose this on 31 December 2026 (#300).

During each corpus run, the pinned binary decides which TruffleHog draws hold. A detector checks a value in ways that its patterns do not show. A committed seed would not do, because Python keeps only `random()` the same across versions. Claude decided this on 31 December 2026 (#300).

Some TruffleHog detectors check a value in ways that a drawn line rarely meets, such as a checksum. For each one, `corpus_trufflehog_recipes.py` writes a value in the provider's form. Claude wrote each recipe in its own words after reading the detector's source. The module stays GPL-3.0-or-later, as no code of TruffleHog is copied. It holds a few short facts from that source, such as the marker `YXdz` of an AWS session token. Claude decided this on 31 December 2026 (#300), and the user can choose otherwise.

A file of planted secrets tolerates some findings on a line that no case names. Those are the findings of a secret scanner or of Bandit's B105. They fail nothing, and the report counts them. Each of those rules has its own cases. Claude decided this on 31 December 2026 (#300).

People edit TOML. Outputs and data exchange use JSON. Define each structure once with a JSON Schema. Use YAML only where a tool requires it.

## Tools and containers

Before pulling a container image, present its publisher, repository, digest, and any signature or attestation to the user. Wait for approval.

Never run a container as root. Run each one with a user that is not root and the restrictions that the brief sets.

Each container mounts its scratch folder `/tmp` with programs forbidden. The Jazzer container alone mounts it with programs allowed, since Jazzer unpacks its native driver there and loads it. The user approved this exception on 22 December 2026, for #461.

A scanned tool version must be at least seven days old, as the brief's supply-chain rules require.

The user made one exception on 20 December 2026. ForePass pins `eclipse-temurin:21-jdk-noble` at digest `sha256:a14f6874e06bff96fbb3eba067a30fdb3581cf6ec59e1666b0e32b8635242138`, built on 16 December 2026, four days before that pin.

On 20 December 2026 the user approved one set of self-built images for the Java work of #445. Each image builds on that Temurin image. Each downloads its tool from Maven Central or the tool's GitHub releases, pinned by version and checksum, at least seven days old. The set is SpotBugs with Find Security Bugs, PMD, Error Prone, NullAway, FreeMarker, Velocity, PIT, JaCoCo, Jazzer, and Infer.

The user added Apache Maven 3.10.3 the same day, for the dependency download of ForePass's own build. ForePass never runs a target's Maven wrapper, because it downloads from an address the target controls. The user also approved the Maven goals that the image holds: maven-dependency-plugin 3.11.0 and maven-help-plugin 3.6.0. The image checks each jar by SHA-256. The approval covers the default lifecycle plugins of Maven 3.10.3 that come with these goals.

On 24 December 2026 the user chose that ForePass's Gradle build runs the exact Gradle release that a target's wrapper names, for #467. ForePass never runs the wrapper script or its jar. It downloads that release from services.gradle.org only, in a container with no copy of the target.

On each run, the release must match Gradle's published SHA-256 and carry a PGP signature from a key that gradle.org/keys lists. The image holds those keys. A signature of Gradle's previous key counts only before its revocation on 8 August 2026. The seven-day rule holds for the release, by its signature date.

On 24 December 2026 the user approved Temurin 25 for #476, from the official image `eclipse-temurin:25-jdk-noble` at index digest `sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1`. It is Temurin 25.0.5.1+2, built on 16 December 2026. The user chose that each Java image holds both JDKs, not a separate image for each JDK. A Gradle build compiles all its projects in one process, so its container needs both.

On 27 December 2026 the user approved Temurin 17 for #484, from the official image `eclipse-temurin:17-jdk-noble` at index digest `sha256:e1023fefc4dc08fe5d48911edd23a43534c131cd06565857761a6485c59066c4`. It is Temurin 17.0.21.1+2, built on 16 December 2026. Only the image of ForePass's Java build holds it, in `/opt/java/jdk17`. A Gradle toolchain that asks for Java 17 or older compiles on it. A Groovy compiler reads the classes of the JDK that it runs on.

Each Java image copies the JDK 25 folder into `/opt/java/jdk25`, beside its Temurin 21 base. A module that compiles for Java 22 to 25 runs on JDK 25, and any other module on JDK 21. A tool that reads all modules in one run uses the newest JDK that one of them needs. The image tags end in `-jdk25`, so an older image without the second JDK is not used.

A compile task can ask for a JDK newer than 25, such as javac 27, but set a release that JDK 25 covers. It then compiles on JDK 25 for that release, and the summary names it. A `JavaExec` task that asks for a newer JVM runs on JDK 25 the same way. ForePass added this rule on 26 December 2026, for caffeine, which compiles for release 21 with javac 27. The user can reverse it.

On 24 December 2026 the user also approved Ubuntu's `git` package 1:2.43.0-1ubuntu7.5 in the Java build image, for #475. Ubuntu published it on 1 December 2026. Its dependencies, such as `git-man`, come from Ubuntu's signed archive at the versions of the build day, without a pin. A Gradle build of the copy gets a new repository of one commit, which holds the copy's files. The copy never gets the target's `.git` folder, because its history can hold anything. The commit has a fixed author and date, so the same files give the same revision.

Infer's release is an xz archive for Linux x86_64 only, so its image is built for linux/amd64 on the same Temurin index digest. A builder stage installs `xz-utils` 5.6.1+really5.4.5-1ubuntu0.4 from Ubuntu's signed archive to unpack it. The final image keeps only Infer's folder. The user approved this package on 22 December 2026, for the Infer work of #459. The precedent is the plpgsql_check image, with its PGDG package on Debian.

Never give a container the Docker engine's socket. The engine can mount the user's files, so the socket gives a container the user's files and other containers. The user decided this on 20 December 2026. A test that needs Testcontainers is skipped in PIT's normal container, and the report names it. Since 26 December 2026, the setting `test_vm = true` runs such tests in ForePass's test VM (#466), under the scoped exceptions below.

On 26 December 2026 the user chose the test VM of #466. It is a Lima VM of its own, `forepass-tests`, with the design of the research 07 lab VM. It runs in plain mode, with no mount, no port forward, and no access to the host's loopback. The command `forepass init` creates it, and a scan never creates or deletes a VM. The grant `[network] testcontainers = "pull"` lets the VM download the images that the target's tests name.

The same day the user chose rootless Podman for the test VM, Ubuntu's package 4.9.3+ds1-1ubuntu0.2. A spike showed that the socket of root Docker is root on the VM. The tests run as the VM user `tester`, uid 2000, with the subuid range 200000 to 265535. A firewall rule for IPv4 and IPv6 covers that uid and that range. So each container of the tests falls under it, whatever user it names. Such a uid reaches only the VM's loopback, and there no port below 1024, so neither sshd nor DNS.

The spike's rule covered each uid from 1000 up. The build narrowed it, since Lima's own user takes the host's uid, which is often 1000 on Linux. The wider rule would cut Lima's own session.

Rootless Podman needs Ubuntu's `uidmap` 1:4.13+dfsg1-4ubuntu3.4 and `slirp4netns` 1.2.1-1build2, which the VM pins with Podman. The VM's setup removes snapd, lxd-installer, PackageKit, fwupd, ModemManager, and UDisks, and disables systemd-resolved and Podman's root service. Each of them answers an ordinary user and could reach the network for it. A fixed `resolv.conf` names Lima's DNS server, which the firewall lets only system users reach.

The same day the user chose Ubuntu's `netavark` 1.4.0-4 and `aardvark-dns` 1.4.0-5 for the test VM. With them, a test's containers on a network of their own find each other by name. netavark starts aardvark-dns through a systemd user manager, so the helper starts `tester`'s manager for each job, with no linger. The manager stops when the job ends.

The summary names an image only when a mirror's cache holds that digest for that repository. A test can write `tester`'s own list of images, and it cannot write the mirrors' cache. A unit installed by the helper sets the firewall at each boot, before cron. Each reset sweeps each file system of `/proc/mounts` and System V IPC for `tester`'s uids, and stops when anything stays. A lock on Lima's own folder of the VM lets one run at a time use it, and writes no file.

On 26 December 2026 the user chose that only the per-target file may set `test_vm`, as for the grant. The setting gives the target's tests a container engine.

On 26 December 2026 the user also chose two more rules for the test VM. `forepass fuzz` honors `test_vm = true`, as PIT does (#481). And `forepass tools check` (#316) reports each package pin of the test VM that Ubuntu has replaced, while `forepass init` names a pin that does not install (#482).

A step in the test VM brings back only its named results (#481). The helper tars them as `tester` and keeps regular files with plain names. It stops at 64 MiB a file, 512 MiB a step, and 20,000 files a step. The host checks each name and limit again, and writes each file inside the step's folder or the fuzz state. A step that names no results gets PIT's fixed files.

On 28 December 2026 ForePass chose, for #483, how the Java tools treat code in other languages. A module's own class folders of Groovy, Scala, and Kotlin go on its classpath, as in Gradle's own test task. PIT runs the tests of each language, and Jazzer finds a fuzz test of any language. The tools that analyze classes never read those folders.

By default PIT mutates the classes of Java files only, since PIT's FAQ says that its mutants of other languages are mostly junk. PIT's own filter `FGROOVY` already drops the mutants of Groovy classes. ForePass also skips each Kotlin or Scala class of the Java folder, by its `SourceFile` attribute. The setting `pit_other_languages = true` mutates them, since some users may want those mutants. The old code mutated them, and gave no finding, since it found no source file.

On 28 December 2026 the user accepted planted cases as the proof for the Java checks of rows T03-07 and T03-10 (#486, #487). A tenant filter that one search misses belongs to a multi-tenant service, which is likely private code. A model that loads from what a request names is also unlikely in open-source code. Research 11 lists the public repositories that were searched.

On 27 December 2026 the user chose ForePass-written Opengrep rules for Java code that calls a model (#473). They cover rows T03-01, T03-03, T03-05, T03-06, and T03-08. The survey found no open-source tool with such rules. The rule for a model's reply in SQL or a shell does not merge with Find Security Bugs' injection rules. The two name different rows, and the merged view keeps one category for each finding.

On 27 December 2026 the user chose to finish the whole T03 track for Java, with rows T03-04, T03-07, T03-09, and T03-10 too (#473). The tenant check of row T03-07 reads the section `[tenancy]` of the taxonomy's tenancy model. Without it, the check does not run. The check names a search without the tenant filter only when the filtered searches are more than half of the searches in view. The key `outlier_share` changes that share. A search whose filter is out of view is never a finding.

On 27 December 2026 the user chose ArchUnit and jdeps for rows T07-01 to T07-03 of Java code (#474). Both read the class uses, and ForePass checks them with one set of rules, so the merged view joins their findings of one class pair. The section `[architecture]` names each component once, with its Java packages, and the layers and forbidden dependencies name the components. Without components, no rule runs, and the run's message counts the package cycles. Each of 12 public libraries has package cycles, so a default check would flag nearly every target.

On 27 December 2026 the user chose strict layers as the default (#474). A layer may use only the layer right below it, so a controller that calls the database directly is a finding. The setting `layers_skip = true` lets a layer use any layer below it. The user's rule: when it is unclear how a check should behave, the choice becomes a setting, with the default that the user picks.

A scan starts the test VM when it is stopped, and stops it again at the end. ForePass runs the test VM on macOS only, since Lima closes the host's loopback only with Apple's Virtualization framework. `forepass init` refuses on another host until ForePass has checked it.

Image downloads come from read-only mirrors on that loopback, Ubuntu's `docker-registry` 2.8.2+ds1-1ubuntu0.24.04.3, which the user approved the same day. One mirror runs for each of Docker Hub, GitHub's registry, and Quay. Each refuses a push.

The test VM is a scoped exception to four rules. Each holds everywhere else:

- The test container gets the socket of the VM's rootless Podman. It never gets the socket of the user's engine.
- The target's service images, such as `postgres`, run as their images define. In rootless Podman, their root user maps to `tester`.
- The target names its service images, so the user cannot confirm each one. The grant is the consent, and the summary names each image with its digest.
- PIT's container in the VM has the VM's network as `tester`, so it reaches the ports that the test containers map. The rules for `tester`'s uids still apply.

A tool with no published image gets a `Dockerfile` and a `build.sh` under `containers/<tool>/`, so a user can build the image.

Run each test tool, such as BATS, in a container. Do not install a test tool on the host.

When the Docker engine stops responding, an agent may restart it, with `orb restart docker` or by restarting OrbStack.

Pin each runtime Python dependency of ForePass to an exact version, at least seven days old, in `pyproject.toml`. PyYAML 6.0.4 was the first, on 17 December 2026.

Honor the settings in a target's own tool settings file that describe the target or add checks. Drop the settings that hide a finding, and report the file. Decision D36 records this.

When tools of different origin check the same issue, run each check, and let the merged view count the finding once. Skip only a fork of a tool, or a rule that reimplements another tool. Decision D40 records this.

On 28 December 2026 the user chose three rules for `forepass tools check` (#316). First, the command contacts no service unless the global setting `tools_check_network = true` allows it. It sends only the names and versions of ForePass's own tools.

Second, the setting `github_login` chooses how it calls GitHub. The value `"token"` reads the environment variable `FOREPASS_GITHUB_TOKEN`, and `"current"` uses the login of the GitHub CLI. The value `"none"` sends no token. ForePass chose `"none"` as the default, since it uses no account of the user. Third, the first version checks each pinned tool and each part that the self-built images bundle, such as base images, jars, and Python packages.

The same day, the user narrowed "each part" to the parts that a Dockerfile or build script names. An example is the PIT image's base image and its 12 jars. The packages that pip, npm, or Ubuntu bring in are not checked. The user also chose to leave those packages unpinned, so a rebuild of an image can install other versions of them.

On 30 December 2026 the user changed that rule for Python (#319). Each Python image pins every package that it holds, by version and hash, and each one is a part. The packages that npm or Ubuntu bring in stay as before.

On 30 December 2026 the user answered "Yes" to a question in #519, whose comment quotes it. The question asked whether to pin the ESLint image's npm packages, and to use the snapshot archives for apt. The other choice was to leave both unpinned. The pin meant a lock file written with npm's `--before`, set to seven days ago, and installed with `npm ci --ignore-scripts`.

So each Node image locks every package by version and SHA-512, and its build runs no package's script. The user chose the same day that only the packages that `package.json` names are parts. The locks still pin every package by hash.

Ubuntu's snapshot archive answers 401 for arm64, so the snapshot plan could not cover an arm64 build. On 30 December 2026 the user chose to pin each Ubuntu package that an apt install adds or changes, by exact version, on both architectures. Each image lists them in its `apt.txt`, and the build fails when apt changes any other package. A network test reads each version's publish time from Launchpad.

The Java build image's git needs curl, libcurl4t64, and libcurl3t64-gnutls at 8.5.0-2ubuntu10.18. Ubuntu published that fix in its Security pocket on 28 December 2026. The only other version is from April 2024. On 30 December 2026 the user approved 10.18 as an exception to the seven-day rule. The approval is written above each of the three pins, and the test accepts a younger pin only with it.

The plpgsql_check build upgraded the base image's PostgreSQL server when its package needed a newer one (#521). The user chose on 30 December 2026 that the build fails then, and names the version that the package needs. So the image always runs the user's own server version.

The test VM's provision script pins seven Ubuntu packages by exact version, and apt resolves their dependencies at provision time. On 30 December 2026 the user chose to leave those dependencies unpinned, since each pinned package states its dependencies itself. A dependency that is a range can still take a version younger than seven days, so this is a known limit of the test VM.

The user stated the principle behind these choices on 30 December 2026. A tool's top-level packages must be pinned, so that no update changes or compromises the tool without the user's knowledge. A pinned package may express its own dependencies through ranges. The pins of whole closures for Python, npm, and the ForePass images' Ubuntu packages go further than that minimum, and they stay.

A local image that lags its folder is such a surprise too (#520). So each `build.sh` labels its image with the hash of its folder, and a run never uses a self-built image whose label differs. A scan never builds an image, so it names the build script instead.

`tools.parts.toml` records each part of each tool, beside `tools.lock` (#489, #490). A change that adds or updates a pin in a Dockerfile, a build script, or `tools.lock` updates the record in the same commit. A test fails until it does. Then `scripts/refresh_tool_parts.py` fills the part's baseline from primary sources: the part's own registry, `git ls-remote`, and GitHub's API. When GitHub names no SPDX license, write it from the license file at the tag. Only GitHub's API gives the IDs of a repository and its owner.

On 28 December 2026 the user chose how `forepass tools check` reads NVD (#491). NVD's CVEs reach the check through OSV, which converts them into records with commit ranges, and ForePass asks OSV by each part's recorded commit. ForePass reads NVD itself for the severity of each CVE. A search of NVD by CPE runs as well when the global setting `tools_check_nvd_cpe = true` allows it, which is off by default. It reads the CPEs that a person chose for each part in `tools.parts.toml`, or "none". NVD's search returns CVEs for other versions, so ForePass applies each CVE's own configuration with the CPE matching rules of NIST IR 7696.

On 28 December 2026 the user made three more choices for `forepass tools check`. First, a list of reviewed advisories, like the accepted-risk register for targets, keeps a known advisory with no fix from failing each run (#498). Each entry has a reason and a review date, and it stops applying when the pin changes, a fix appears, or the date passes. Second, ForePass's own runtime dependencies in `pyproject.toml` are parts of the record, used by `forepass` (#499). When a tool's image pins the same package at the same version, the two share one part, which names both files. Third, the user approved the upgrade of ASM to 9.11.1 in the PIT image, which fixes CVE-2026-112046 (#495).

On 29 December 2026 two more cases end a review (#498). A source names a commit that fixes the advisory, or a release past the pin appears. A source can lag behind a fix, as for PyYAML 6.0.5. A newer release is not a known fix, so the global setting `tools_reviewed_lapse_on_release`, true by default, decides that case.

On 29 December 2026 the user chose the rules of the source `watch` of `forepass tools check` (#492). These are its definitions:

- A repository is inactive when GitHub's `pushed_at` is more days ago than the global setting `tools_check_inactive_days`, which is 365 by default.
- A change of maintainers is any name added to or removed from the list of the package's registry. The lists are PyPI's roles, npm's collaborators with write access, NuGet's owners, and Hackage's maintainers. The first list is from 29 December 2026.
- A tag in an image's reference floats, and a newer build behind it is an item that sets the exit status. A release's tag, in the field `image_tag`, should never move.
- Each kind of the source is an item that sets the exit status, but for an inactive repository. An entry of `tools.reviewed.toml` can cover one by part and kind, with the state that it reviewed.

Later on 29 December 2026 the user changed the rule for an inactive repository (#502). No activity can mean that a tool is complete, not abandoned. What counts is the project's notice that it is deprecated, abandoned, or superseded. So an inactive repository with no notice is listed, and it does not set the exit status. The global setting `tools_check_inactive = "item"` makes it an item.

A notice is an item whatever the activity. It comes from the registry's own field of deprecation, from the repository's description, or from the README of an inactive repository. A line of prose counts only when it names the project or stands alone.

On 29 December 2026 the user approved the newer builds of six base images (#500). Each new digest must still meet the seven-day rule. The exception of 20 December 2026 covered one Temurin digest only, so it does not apply. Docker Hub's tag API and MCR's catalog give the time that each tag moved, which is no earlier than the build. ForePass pinned four builds that day:

- `eclipse-temurin:21-jdk-noble` at `sha256:94b1944cddd1829ecf6adec6f7b0dd9eb8727320d91309cf053ee9429baf5630`, pushed on 21 December 2026.
- `python:3.12-slim-bookworm` at `sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2`, pushed on 19 December 2026.
- `node:22-bookworm-slim` at `sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e`, pushed on 19 December 2026.
- `debian:bookworm-slim` at `sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c`, pushed on 19 December 2026.

The build of `postgres:17`, pushed on 22 December 2026, and the build of `mcr.microsoft.com/dotnet/sdk:10.0`, changed on 24 December 2026, wait for the rule.

On 29 December 2026 the user chose four rules after an outside review of 21 December 2026, whose findings `review/README.md` tracks:

- A required check that did not complete gives exit status 3, as in `forepass tools check` (#503). A new high finding still gives 1. A tool that a setting leaves off, or that has no input, does not count.
- When ForePass picks a baseline itself, the same target means the same git remote and path in the repository (#504). A folder that is not in git falls back to its resolved path.

Claude chose the details of #504 on 29 December 2026. A wrong match can hide a new high finding, and a wrong miss only reports a finding as new. So each unsure case does not match.

- The remote is `origin`. A repository with no `origin`, or one whose remote is on the local disk, uses its resolved folder.
- A record from before #504 has no identity. It matches a target of either kind at the same resolved path, since it is the same folder. So a repository keeps its history across the upgrade.
- The baseline is the latest finished run named before the current run. A run whose `run.json` is missing, partial, or says it did not finish is never the baseline.
- An expired acceptance of a high finding fails each run, until the finding is fixed or accepted again (#508).

Claude chose the removal case of #508 on 29 December 2026. A removed acceptance of a high finding fails the run where it ended, since a later run has no record of it. An expired entry stays in the register, so it fails each run.

Claude chose the details of #507 on 29 December 2026. A suppression entry takes the fields rule, tool, version, message, and paths, and rule is required.

Any other field, a wrong type, or an empty list of paths stops the run. With no paths, an entry covers every path.
`version` matches the version of the finding's tool in `tools.lock`, and `message` matches a text in the finding's message.

No entry removes the record of a suppression comment or of a tool's ignore file.

Claude chose the details of #505 on 29 December 2026. The scan's `diff.md` and `forepass diff` call one comparison, `compare_runs`, which reads what each run recorded.

An earlier finding that the current run suppressed or left out is not fixed. A fixed issue counts once, whatever tools reported it, and a new accepted risk counts once for each register entry.
A suppression entry is new when the baseline had no entry with the same fields and source file.

Claude chose the PMD fix of #509 on 29 December 2026. PMD matches a close target by name alone, so ForePass runs CloseResource twice, and counts a shutdown only for `ExecutorService`.

The user approved the VM package `catatonit=0.1.7-1` on 29 December 2026, for Podman's `--init` (#510). `forepass init` installs a new VM package in place on an older VM.

ForePass refuses to run as root or in group 0 (#510). The VM probe's privileged root container is the one exception, since it is the probe's negative control.

The user chose on 29 December 2026 that a network grant takes only its documented modes and `"none"` (#511). `true`, `false`, and `"off"` are errors.

A scan never pulls an image, even one pinned by digest (#512). You pull or build each image first, and a missing image leaves its check incomplete, with exit status 3.

The agent brief quotes each finding's message, the one place where a report shows a tool's text (#514). The brief caps the message, masks each value with the shape of a key, and shows it as data in one code span.

Each rule that ForePass writes has its own fix in the agent brief. A test fails when a new rule has none.

ForePass reads `tools.lock` and the files beside it only from its installation or its checkout, never from the working folder (#515). A scan runs in the target, so a target's own lock must not choose the images that scan it.

The user chose on 29 December 2026 that the wheel ships `containers/`, so that you can build a self-built image from an installation. The user approved setuptools 84.2.1 as the pinned build backend.

When a setting has an environment variable, the variable wins over a target's `forepass.toml`, which wins over the global file (#516). The user chose this on 30 December 2026. A setting gets a variable only when one is added for it, so not every setting has one. `FOREPASS_CONTAINER_RUNTIME` is the first.

The user chose on 29 December 2026 to build `--finding-level` now. A level other than `high` needs `--force-fail-on-findings`, and that option cannot join `--force-success`.

Each Python image installs with `--uploaded-prior-to P7D`, so its build fails on any file younger than seven days (#319). The user approved pip 26.3.1 on 30 December 2026 for that check. The base image's pip 25.0.1 installs only that pip, by hash, and the new pip then checks every package, itself too.

The Bandit image of 29 December 2026 held Pygments 2.21.1, which pip took at 6 days and 11 hours old. The user chose on 30 December 2026 to keep that version, since it now meets the rule.

The build scripts read no setting, so the images check a fixed seven days. The setting `min_tool_age_days` applies to the check of a Gradle release. The Temurin digest that the user excepted on 20 December 2026 is no longer pinned, and a test keeps it out.

`./build.sh` installs the dev extras with `--uploaded-prior-to P7D` too. They stay unpinned, so the cutoff limits their age and not their versions. When the pip of `.venv` is older than 26.1, the script first installs the pip of `pip.txt`, pinned by hash. A test keeps that file equal to each image's.
- A network grant accepts only each tool's documented modes and "none" (#511). Any other value stops the run.

The provenance rule settles a fifth: each image runs with `--pull never` (#512). A missing image stops its runner with the command that pulls or builds it.

## Work tracking

For a Codex review, start with the [review tracker](review/README.md). Check relevant prior findings and changes since the recorded commit.
Update the tracker after each review. Keep the original reports and record evidence before closing any finding.

Track work in GitHub issues as Milestone, Epic, Feature, and Task or Bug.
Each issue category maps to an Epic, and each taxonomy row maps to a Feature. A row with two tracks gets one Feature for each track.
File the Tasks for a Feature when the Feature starts.
Before filing or closing an issue, check the brief, the taxonomy, the coverage matrix, and the open issues for the whole category.
Do not close an issue after one slice of its scope.
Fix a gap or a defect when it is found. Do not defer it to a later step as debt. A known gap in a check is a defect of ForePass.

Never excuse a defect as older than the current change. Claude wrote each file of this repository, code and docs alike, so each defect is Claude's to fix. The user set this rule on 30 December 2026.

Write each issue in the style of [the language guide](<instructions/LANGUAGE.md>).
Use the GitHub account `priyavijaikalyan2007` for every GitHub action in this repository: issues, comments, edits, and closing. The user decided this on 19 December 2026.

## Operations

Commit verified work directly to `main` for now, and push each green commit.
Run `./scripts/repo-index.sh rebuild` after each commit.
Run ./test.sh for the tool test suite, and ./test.sh scripts for the root script tests.
Put repository-wide tests in `test/`, such as the BATS tests in `test/scripts/`.

## Public repository

This repository is public. Keep the security posture of the user's own systems out of it.
That covers red team findings, deployed settings, service accounts, and the versions that production runs.
Write research about a sample in general terms, such as "the sample identity provider".
A spec goes in `specs/`. A report about a target goes in the target's own repository, and that target's team acts on it. The user decided this on 19 December 2026.
ForePass's own files do not name a sample target. They say "the sample application" and "the sample identity provider".
A research record keeps methods, tool behavior, and lessons. Results about a sample go to that sample's team. The user decided this on 19 December 2026.
Issue text follows the same rule. Delete and repost a comment instead of editing it, because GitHub keeps the edit history.

## User documentation

Write the user-facing documentation in `docs/` as each piece is built, in the same change.
Write each page of `docs/` in the style of [the language guide](<instructions/LANGUAGE.md>). Before each commit that changes a page, run `scripts/check_language.py --since HEAD` on it, and fix each problem that it reports. The user asked for this on 21 December 2026.
Give each tool that ForePass runs its own page, and keep the ForePass pages current: the overview, configuration, run outputs, and each command.
Write each page for a reader outside this repository. The pages will be published on the outcrop.us site.

## Ownership and licensing

Files from the instruction library keep MIT, such as `AGENTS.md`, `CLAUDE.md`, `configure.sh`, and `instructions/`.
Each file that this project creates or completes uses GPL-3.0-or-later.
A root document or script from the template moves to GPL-3.0-or-later in the change that completes it.
The root `.forepassignore` leaves the instruction library out of the ForePass self-scan.
Add a line to it for each new library file outside the paths it lists.
Use the root LICENSE as the authoritative license file for copyright headers.
Preserve required third-party notices and copied instruction-library attribution.
Contributions are limited to maintainers. The project accepts issues, and no pull requests.
