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
| ForePass's own build | The per-target grant `network = { maven = "resolve" }` is set, and the project has a `pom.xml` | For the download only |
| No build | Neither is set | None |

With no build, the tools that read class files skip. The run summary has a
`java-build` row that names the settings that start the build.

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

## ForePass's own build

With the grant, ForePass builds a Maven project itself:

```toml
[network]
maven = "resolve"
```

ForePass runs Maven 3.10.3 on the Temurin 21 JDK in its own image,
`forepass/java-build:3.10.3`. Build it with `containers/java-build/build.sh`.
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

A module that does not compile is skipped by the tools, and the summary gives
Maven's reason. Two common reasons:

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
its source folders, and its Java release. ForePass reads the release from the
compiler plugin's `release` or `source`, or from the properties
`maven.compiler.release` and `maven.compiler.source`.

## Limits

- ForePass's own build reads Maven projects only. A Gradle project needs your
  own build, with a command that writes each classpath file.
- A test that starts its own containers, such as with Testcontainers, cannot
  run. No container gets the Docker engine's socket. Issue #466 tracks a
  separate engine for such tests.
- ForePass compiles the main code, not the tests.
