<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: d191fb2b-bbe3-4b25-9310-def5e9328a7d
Created: 2026
-->

<!-- AGENT: User documentation for the Java build stage and its settings. -->

# The Java build

Some Java tools read compiled code, not source. [SpotBugs](java-spotbugs.md)
reads class files.
Error Prone and NullAway run inside the Java compiler, with your project's
classpath. ForePass's check of `META-INF/services` lines reads class files to
confirm that each provider implements its interface. So ForePass compiles a
copy of your Java code once per run, and these tools read that build.

The tools that read source still run without a build. Examples are PMD,
Opengrep, and ForePass's own checks of Maven, services, and template files.

## The three ways to build

ForePass takes the first way that applies.

| Way | When | Network |
|---|---|---|
| Your own build | The per-target settings `java_build_command` and `java_build_image` are both set | None |
| ForePass's own build | The per-target grant `maven = "resolve"` is set for a `pom.xml`, or `gradle = "resolve"` for a Gradle build | For the download only |
| No build | Neither is set | None |

With no build, the tools that read class files skip. The run summary has a
`java-build` row that names the settings that start the build. The run exits
with status 4, since those checks wait for a setting. To disable the build and
exit 0, set `java_build = false`. A grant of `"none"` for each build that your
project needs, such as `maven = "none"`, does the same. See [Checks that wait for a setting](configuration.md#checks-that-wait-for-a-setting).

Each way builds a copy of your project in the run's scratch folder, never your
project itself. ForePass deletes the copy when the run ends, because it holds
your source. The copy omits these folders:

- caches and tool environments, at any depth, such as `.git`,
  `node_modules`, `.gradle`, and `.venv`.
- build output, but only beside the build file that writes it. These are
  `target` beside a `pom.xml`, and `build` beside a Gradle build file. They
  are also `bin` and `obj` beside a .NET project file. So the copy builds
  from clean folders.

A source folder or a Java package named `build`, `target`, `out`, or `vendor`
stays in the copy.

## Your own build

Name a shell command and an image on your machine, in the per-target
`forepass.toml`:

```toml
java_build_image = "my-build:21"
java_build_command = "mvn -o -B -ntp -Dmaven.repo.local=/work/m2 -Dmaven.repo.local.tail=/opt/m2 compile org.apache.maven.plugins:maven-dependency-plugin:3.11.0:build-classpath -Dmdep.outputFile=forepass-classpath.txt -DincludeScope=compile"
```

Both settings are permissions, because the command runs your project's code. So
only the per-target file may set them. ForePass runs the command like this:

- In the image that `java_build_image` names. ForePass never pulls it, so pull
  or build it yourself first.
- With no network, a read-only root, no Linux capabilities, and no new
  privileges.
- As your own user and group, not as root. That user has no entry in the
  image's passwd file, so `HOME` is `/work/home`. Java reads its `user.home`
  from the passwd file, not from `HOME`, so pass `-Duser.home=/work/home` if
  your build reads it. ForePass keeps the `MAVEN_OPTS` of your image.
- In the copy, which ForePass mounts at `/work/src`, as the working folder.
- With no access to your Maven settings, your local repository, or the Docker
  engine.

Since the command runs with no network, the image must hold your dependencies
already. Keep them in a folder that any user can read, such as `/opt/m2`. Then
pass that folder as `-Dmaven.repo.local.tail`, as in the example. Maven writes
lock files into its local repository even when it works offline, so the
writable `-Dmaven.repo.local=/work/m2` must come first. That is Maven's chained
local repository, from Maven 3.9 on.

The command writes each module's classpath to a file in the module folder. By
default the file is `forepass-classpath.txt`. The setting `java_build_classpath`
names another file:

```toml
java_build_classpath = "classpath.txt"
```

The file holds paths separated by `:` or by line breaks. After the command,
ForePass copies each jar and folder of each classpath out of the image. It
must copy them, because the image's repository is gone when the container
stops. ForePass first removes
any classpath file that your project holds already, so a stale file never reads
as this build's output.

ForePass reads a module's classes from `target/classes`, as Maven writes them,
or from `build/classes/java/main`, as Gradle writes them. A module that wrote no
classpath file is still checked, without its dependencies, and the summary says
so. So the command can run Gradle too, if it writes each classpath file.

### Your own build for the tests

[`forepass mutate`](java-pit.md) and [`forepass fuzz`](java-jazzer.md) run your
tests, so they need the compiled tests and their dependencies. ForePass tells
the command which build it needs, with the variable `FOREPASS_TESTS`:

- `forepass code` sets it to `false`. The command compiles the main code and
  writes the compile-scope classpath.
- `forepass mutate` and `forepass fuzz` set it to `true`. The command compiles
  the tests too, and writes the test-scope classpath to the same file.

With Maven, one command can serve both. The image test of ForePass runs this
one. Its project keeps its offline Maven repository in the folder
`offline-repo`, so the copy at `/work/src` holds it:

```toml
java_build_command = 'if [ "$FOREPASS_TESTS" = true ]; then goal=test-compile; scope=test; else goal=compile; scope=compile; fi; mvn -o -B -ntp -Dmaven.repo.local=/work/src/offline-repo $goal org.apache.maven.plugins:maven-dependency-plugin:3.11.0:build-classpath -Dmdep.outputFile=forepass-classpath.txt -DincludeScope=$scope'
```

ForePass reads a module's test classes from `target/test-classes`, as Maven
writes them, or from `build/classes/java/test`, as Gradle writes them. It reads
the test sources from `src/test/java`. A Gradle build keeps the test resources
in `build/resources/test`, so its test classpath file should name that folder.

The test-scope classpath of a JUnit 5 project often lacks the JUnit Platform
launcher. Surefire adds it only while the tests run. Gradle before 9.0 adds it
from its own distribution, and from 9.0 on the project must declare it. ForePass copies
it from Maven Central, with its own build image, as its own build does. It
needs the grant `maven = "resolve"` or `gradle = "resolve"` for that. Without
the grant, the summary of the Java build names the jars that the tests lack.

## ForePass's own Maven build

With the grant, ForePass builds a Maven project itself:

```toml
[network]
maven = "resolve"
```

ForePass runs Maven 3.10.3 on the Temurin 21 JDK in its own image,
`forepass/java-build:3.10.3-jdk17-jdk25`. The image also holds the Temurin 25
and Temurin 17 JDKs, and git. Build the image with
`containers/java-build/build.sh`. In a Maven build, a module whose release,
source, or target is 22 to 25 compiles with the javac of JDK 25. Any other
module compiles with the javac of JDK 21. Only a Gradle build uses JDK 17.

`containers/java-build/apt.txt` pins git and each Ubuntu package that it adds
or changes by exact version, and the build fails when apt changes any other
package.

For each reactor root, that is each `pom.xml` that no other pom lists as a
module, ForePass takes two steps.

First, with the network, it downloads what the build needs. This container
sits on the container engine's default network. It runs Maven goals that
ForePass pins, and no goal of your project runs. ForePass's image holds these
plugins already, so no run downloads them. The image build checks them
against Maven Central's checksums, and checks each plugin jar against a
SHA-256 in the Dockerfile:

- `maven-help-plugin:3.6.0:effective-pom`, to read each module.
- `maven-dependency-plugin:3.11.0:go-offline`, for the plugins and their
  dependencies.
- `maven-dependency-plugin:3.11.0:resolve`, for the dependencies, with
  Maven's own resolution, so the versions match the build's.
- `maven-dependency-plugin:3.11.0:get`, for each annotation processor of the
  compiler plugin, which `go-offline` omits.

Maven loads the build extensions that your project declares, in
`.mvn/extensions.xml` or in a pom, for each of these goals. That code runs with
the network. It runs in the container, with no access to your machine.

Maven also reads `.mvn/maven.config` and `.mvn/jvm.config`, as it would in your
own build. ForePass passes no settings file of its own, but `maven.config` can
name one with `-s`, and that file can name a mirror for each download. To build
without these three files, set:

```toml
java_build_maven_config = "drop"
```

ForePass then removes them from each `.mvn` folder of the copy, and the summary
says how many it removed. The default, `"keep"`, keeps them. A build that needs
its `jvm.config`, such as for memory or module options, can fail without it.

Second, with no network, Maven compiles the copy and writes each module's
classpath. Your project's plugins and annotation processors run in this step.
The classpath holds the jars of every scope, test included. Maven also lists
each module's dependencies with the scope of each, for
[osv-scanner](dependencies-osv-scanner.md) and
[Dependency-Check](dependencies-dependency-check.md). Dependency-Check also
reads the jars of each module's classpath.

The compile runs javac in its own process, through a small wrapper in the
image. The wrapper copies javac's arguments into the work folder, so the Error
Prone pass can compile each module with the same options. It sets the
properties `maven.compiler.fork=true` and `maven.compiler.executable`, and
passes Maven's own JVM options to javac. These options include the ones in
`.mvn/jvm.config`, such as the `--add-exports` options that a build with a
javac plugin needs. A POM that sets the compiler's `fork` to `false` keeps
javac inside Maven, so no arguments are copied. The Error Prone pass then
compiles the module's source folders, as
[Error Prone for Java](java-errorprone.md#how-the-pass-compiles) explains.

Maven reads a dependency that ForePass's image already holds, such as
commons-lang3, from the image's own repository. No other container sees that
repository. So after the compile, ForePass copies each such jar into the work
folder, and each tool gets the whole classpath.

The copy has no `.git` folder, so a plugin that reads the git revision fails
in it. So the compile always sets two properties. Neither plugin changes a
class file:

| Property | Plugin | Effect |
|---|---|---|
| `maven.buildNumber.revisionOnScmFailure=0000000000000000000000000000000000000000` | buildnumber-maven-plugin | `${buildNumber}` is forty zeros |
| `maven.gitcommitid.skip=true` | git-commit-id-maven-plugin | The plugin does not run |

The forty zeros have the form of a git commit ID. Git uses this value for
"no object". So a plugin or a resource that reads the value as a commit ID
still works. The git-commit-id plugin has no property for a fallback value, so
the compile skips it.

Spotless can need git too. On one public project, it failed in the copy
because it found no git repository. The setting below skips it.

Some plugins download a tool or a bundle while they run, so they fail with no
network. Spotless downloads its formatter, the remote resources plugin
downloads license bundles, and Animal Sniffer downloads an API signature. By default the compile runs each plugin, as your
build does. These plugins change no class file, so the tools do not need them.
To skip them, by their own skip properties, set:

```toml
java_build_skip_plugins = true
```

The setting skips these plugins:

| Property | Plugin |
|---|---|
| `spotless.skip` | Spotless |
| `checkstyle.skip` | Checkstyle |
| `enforcer.skip` | Maven Enforcer |
| `rat.skip` | Apache RAT |
| `pmd.skip` and `cpd.skip` | Maven PMD |
| `japicmp.skip` | japicmp |
| `maven.javadoc.skip` | Maven Javadoc |
| `remoteresources.skip` | Maven Remote Resources |
| `animal.sniffer.skip` | Animal Sniffer |

The tools skip a module that does not compile. The summary gives the cause in
fixed words, such as "Maven could not resolve its dependencies."
A log line can quote your code or a repository's address with its password, so
the summary never copies one. For a compile error, it names the file and the
line that javac reports. Run the build yourself to read the whole log. Common
causes:

- A dependency from a private repository. ForePass's build has no
  credentials, so it cannot sign in to one. Your own build, with an image that
  holds the dependency, can build such a module.
- A plugin that downloads a tool while it builds, such as Node.js for a
  frontend. It fails with no network.
- A plugin that downloads while it runs, such as Spotless. The setting
  `java_build_skip_plugins = true` skips the plugins that change no class
  file.
- A step that needs a packaged jar, such as one that unpacks a sibling
  module's jar. ForePass compiles, and does not package.

A module that depends on a module that did not compile is skipped by Maven,
and the summary says so.

### Profiles

A project can add modules only in a profile, such as one that a property
activates. ForePass activates each profile that adds modules, so it compiles
all of your code. When `-P` activates a profile of a pom, Maven deactivates
the `activeByDefault` profiles of that pom. So ForePass names each
`activeByDefault` profile too, and those profiles stay active. The summary
names the profiles.

The setting `java_build_profiles` names the profiles to activate instead. If
you list any profile, list your `activeByDefault` profiles too. To build as a
plain `mvn` build does, with no added profile, set an empty list:

```toml
java_build_profiles = []
```

```toml
java_build_profiles = ["extension"]
```

A test fixture pom, under `src/test` or `src/it`, is not a reactor root.

## ForePass's own Gradle build

With this grant, ForePass builds each Gradle build of your project itself:

```toml
[network]
gradle = "resolve"
```

A Gradle build is a top-most folder with a settings file or a build file, such
as `settings.gradle.kts` or `build.gradle`. A build file under that folder
belongs to that build, so ForePass does not build it alone. A project with
both a `pom.xml` and a Gradle build needs both grants for both builds.

This grant reaches further than the Maven grant. To learn what to download,
Gradle runs your settings and build scripts, and the build logic that they
include, such as `buildSrc`. That code runs with the network, in a container
with no access to your machine. So grant it only for a project whose build
scripts you trust with the network.

### Which Gradle runs

ForePass never runs your Gradle wrapper script or its jar. It reads the
release that `gradle/wrapper/gradle-wrapper.properties` names in
`distributionUrl`, such as 9.9.4. Then it downloads that release from
services.gradle.org, whatever host the file names. The download runs in a
container that holds no copy of your project.

On each run, ForePass checks the release in a container with no network:

- Its SHA-256 must match the one that services.gradle.org publishes. If the
  wrapper pins a `distributionSha256Sum` for a `-bin` release, it must match
  that too.
- Its PGP signature must come from one of Gradle's release keys, as
  [gradle.org/keys](https://gradle.org/keys/) lists them. ForePass's image
  holds both keys.
- Gradle revoked its previous key on 8 August 2026, when a new key replaced
  it. A signature of the previous key counts only when it is older than that
  date.
- The signature must be at least seven days old, by the setting
  `min_tool_age_days`.

ForePass keeps each release in the `gradle-dists` folder of the output folder,
so a later run downloads none. It checks the kept release again on each run.

Gradle runs on Java 21 from release 8.5 on, so a wrapper that names an older
release does not build. Neither does a wrapper that names a release candidate
or a custom distribution. The setting `java_build_gradle_version` names a final
release to run instead, as for a build with no wrapper:

```toml
java_build_gradle_version = "8.14.9"
```

The setting replaces the wrapper's release for each Gradle build of the
project.

### The two steps

For each Gradle build, ForePass takes two steps on the copy:

1. With the network, Gradle configures the build and downloads its plugins.
   Then a ForePass init script resolves each configuration of each project.
   It also resolves the compiler classpath of each Groovy and Scala task,
   which Gradle works out from the Groovy or Scala version of the classpath.
   So each dependency is in the copy's own Gradle folder.
2. With no network, and with Gradle's `--offline` flag, Gradle compiles the
   main classes. Your plugins and annotation processors run in this step.

For PIT and Jazzer, step 2 also compiles the test classes. Gradle adds the
JUnit Platform launcher only while the tests run, so a test classpath often
lacks it. Then ForePass's own Maven downloads it from Maven Central, with the
network, at your JUnit version. It does so under the same grant, and no code of
your build runs in that step.

The Java tools read Java classes only. A module whose Groovy, Scala, or
Kotlin code does not compile still counts as compiled when its Java code
compiles. The note names the failed task.

### Code in other languages

Gradle writes the classes of each language to a folder of its own, such as
`build/classes/groovy/test`. ForePass puts each of a module's own class
folders on its classpath, as Gradle's own test task does. A folder counts only
when its compile ran in that build. So:

- A Java test that calls a Groovy class of its own module finds the class.
- PIT runs the tests of each language, such as Spock specs and Kotlin tests.
  Jazzer finds a fuzz test of any language.
- A module whose tests are all Spock specs still has tests for PIT and Jazzer.
- The tools that analyze classes, such as SpotBugs, never read those folders.

By default, PIT mutates the classes of Java files only. Its FAQ says that its
mutants of a language that it does not support are mostly junk:

- PIT's own filter `FGROOVY` drops each mutant of a Groovy class in any case.
- Maven's Kotlin and Scala plugins write their classes into `target/classes`,
  beside the Java ones. So PIT skips each class whose `SourceFile` attribute
  names a Kotlin, Scala, or other file, and its note counts them.
- The setting `pit_other_languages = true` mutates the Kotlin and Scala
  classes too. ForePass then finds their files in the module's source folders
  of those languages, such as `src/main/kotlin`.

Gradle keeps a module's resources apart from its classes. So each module's
classpath starts with its own test resources, then its main resources, as in
Gradle's own test task. Each Java tool reads that classpath. A test that loads
a file of its resources, such as an SQL script, finds it.

Each Gradle call runs like this:

- With `--no-daemon`, `--no-scan`, `--no-build-cache`, and
  `--no-configuration-cache`. So Gradle publishes no build scan, and it reads
  and writes no build cache.
- With Isolated Projects off, because ForePass's init scripts read across
  projects.
- With its own Gradle user home in the work folder, not your `~/.gradle`. So
  your own `gradle.properties` and init scripts do not apply.
- With JDK downloads off. Gradle downloads no toolchain and no JDK for itself.

### Java toolchains

The image has three JDKs, Temurin 17, 21, and 25. A ForePass init script
points each project's toolchain at one of them. javac gets `--release` set to
the Java version that the toolchain asks for. A project that sets its own
`release` keeps it.

| The toolchain asks for | The project compiles on | For example |
|---|---|---|
| Java 17 or older | JDK 17 | Java 11 compiles with `--release 11` |
| Java 18 to 21 | JDK 21 | Java 21 compiles with `--release 21` |
| Java 22 to 25 | JDK 25 | Java 25 compiles with `--release 25` |
| Java 26 or newer | It does not compile | The summary names the project |

javac compiles for an older release on a newer JDK. A Groovy compiler reads
the classes of the JDK that it runs on. So an older Groovy release, such as
Groovy 4.0.4, needs the JDK that its toolchain asks for. That is why the image
holds JDK 17.

Gradle compiles for Java 25 from release 9.1.0 on, per Gradle's compatibility
matrix. So with an older Gradle, a project that asks for Java 22 to 25 does
not compile, and the summary says why.

A compile task can ask for its own compiler. If it asks for a JDK newer than
25, but its release is 25 or older, it compiles on JDK 25 for that release.
For example, a task can ask for javac 27 to compile for release 21. The same
holds for a task that runs Java code, such as a code generator. The summary
names each such task.

Gradle 8.9 and later read the JDK for Gradle itself from
`gradle/gradle-daemon-jvm.properties`, and Gradle 8.8 from
`gradle/daemon-jvm.properties`. ForePass removes both files from the copy,
because Gradle would download the JDK that they name. Gradle then runs on
JDK 21.

If the file asks for a JDK newer than 21, Gradle 9.1.0 and later run on JDK 25
instead. For example, a build whose file asks for JDK 27 runs on JDK 25. The
summary names the JDK that Gradle ran on. A project that names no toolchain
compiles on that JDK.

### Git

The copy has no `.git` folder, because git history can hold anything, such as
a secret that a later commit removed. So before a Gradle build runs, ForePass
makes the copy a new git repository with one commit. A task that calls `git`,
such as one that writes the revision into a jar manifest, then runs.

- The commit holds each file of the copy that the copy's `.gitignore` files do
  not ignore.
- Its author is `ForePass`, and its date is 1 January 2000. So the same files
  give the same revision.
- The revision is not the one of your repository.
- The repository has one branch, `main`, and no tag. So a task that runs
  `git describe --tags` still fails.

A Maven build gets no such repository. The two properties of the Maven section
stand in for the revision there.

### What the build writes

After the compile, a ForePass init script writes these for each Java project:

- its source folders and its class folders. A project with no Java file, such
  as one of Kotlin or of resources only, is no module for the Java tools.
- the compile and runtime classpath of each source set, such as `main`,
  `test`, `integrationTest`, or `testFixtures`. A sibling project's jar becomes
  the class and resource folders of its source set, such as `testFixtures`
  for `testFixtures(project(':lib'))`, since ForePass does not package.
- each dependency, with the jar that Gradle resolved.
- the javac options of each compile, for the Error Prone pass. For a source
  set with `module-info.java`, each module of the classpath goes on the module
  path, as Gradle does.
- the settings of the `info.solidsoft.pitest` plugin, for PIT. Its
  `timeoutConstInMillis` is pitest-maven's `timeoutConstant`.

Gradle has no Maven scopes. So ForePass gives each dependency a scope from the
classpaths that hold it:

| Classpaths | Scope |
|---|---|
| The `main` compile and runtime classpaths | `compile` |
| The `main` compile classpath only, such as `compileOnly` | `provided` |
| The `main` runtime classpath only, such as `runtimeOnly` | `runtime` |
| Another source set only, such as `test` or `integrationTest` | `test` |

A classpath that Gradle cannot resolve, such as for a dependency that no
repository holds, is named in the summary. osv-scanner and Dependency-Check
then count that project as not fully checked. So an earlier finding of it
stays open, and is not reported as fixed.

The init script runs inside your build, so ForePass reads what it writes as
untrusted. Each path must sit under the work folder, as
[Links in the build](#links-in-the-build) says.

A finding of a dependency names the project's `build.gradle` or
`build.gradle.kts`. A project with no build file of its own names the nearest
build file or settings file above it.

The tools skip a project that does not compile. The summary names the file and
the line of its first compiler error, and the failed tasks that Gradle reports.
If Gradle cannot configure the build, such as for a plugin that does not
resolve, no project is read. The summary then gives Gradle's cause in fixed
words, such as "Gradle did not find a plugin that the build names." It never
copies Gradle's own text, which can quote your build.

## Links in the build

Your command, plugins, and annotation processors run with the work folder
writable, so they can leave a link to a file of your machine. ForePass reads a
log, a classpath file, or a class folder only when it is no link and resolves
inside the work folder. ForePass omits a classpath entry that resolves
outside the work folder.

## Which checks read the build

- [Java services files and Keycloak providers](java-services.md): whether
  each registered class implements its service, and lines that name a class of
  a dependency jar.

- [PMD for Java](java-pmd.md): the classpath of each module, for its type
  checks.
- [SpotBugs for Java](java-spotbugs.md): the classes and the classpath of
  each module.
- [Error Prone for Java](java-errorprone.md) and
  [NullAway for Java](java-nullaway.md): the copied javac arguments, the
  classes, and the classpath of each module.

## What ForePass reads from the build

For each module, ForePass records its folder, its class files, its classpath,
its source folders, and its Java release. For Maven, ForePass reads the release
from the compiler plugin's `release` or `source`, or from the properties
`maven.compiler.release` and `maven.compiler.source`. For Gradle, it reads the
`release` of the `compileJava` task, or else its target compatibility.

## Limits

- ForePass's own Gradle build needs Gradle 8.5 or later, which runs on Java
  21.
- A project whose release is newer than Java 25 does not compile. With a
  Gradle older than 9.1.0, a project whose release is newer than Java 21 does
  not compile.
- A test that starts its own containers, such as with Testcontainers, cannot
  run in PIT's normal container. No container gets your engine's socket. The
  setting `test_vm = true` runs such tests in ForePass's test VM. See
  [The test VM](test-vm.md).
- On a slice of the target, the build still compiles the whole target, since a
  module of the slice can need a module outside it. See
  [A slice of the target](configuration.md#a-slice-of-the-target).
- `forepass code` compiles the main code, not the tests. Only
  `forepass mutate` and `forepass fuzz` compile the tests too.
