<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 7e402752-1818-475f-8bd6-de166bcf05a3
Created: 2026
-->

<!-- AGENT: User documentation for `forepass mutate`, PIT, its slices, its findings, and its settings. -->

# Mutation testing with PIT

PIT is a mutation tester for Java. It makes one small change to the compiled
code, such as `age >= 18` to `age > 18`, and runs the tests that cover that
line. Each change is a mutant. When a test fails, the mutant is killed. When
every test passes, the tests run the line but do not check what it does.

PIT runs in its own command, `forepass mutate`, and not in `forepass code`. A
mutation run reruns the tests for each mutant, so it takes far longer than the
code track. On jsoup, a mid-size library, four threads had made 7,319 mutants
after an hour, and the run was not done. One package of jsoup took 36 seconds.
PIT runs by default in `forepass mutate`.

```bash
forepass mutate <FOLDER>
forepass mutate <FOLDER> --module core
forepass mutate <FOLDER> --classes 'org.example.parser.*'
```

## What it reports

Each finding is a warning in category 10, for row T10-05 of the taxonomy. A
finding covers one source line, and lists the changes that no test caught.

| Rule | Meaning |
|---|---|
| `pit.survived` | The tests run the line, but none fails when PIT changes it. The tests are weak there. |
| `pit.no-coverage` | No test runs the line, so no test fails when PIT changes it. |

The setting `pit_no_coverage = false` drops the `pit.no-coverage` findings.
The note still counts them. The [JaCoCo import](java-jacoco.md) gives the line
coverage of each module, too.

The note counts the mutants by PIT's status. KILLED and TIMED_OUT mutants are
caught, since PIT counts a test that runs forever as a failing test.

## Code in other languages

PIT runs the tests of each language of a module, such as Spock specs and
Kotlin tests. By default, it mutates the classes of Java files only, since its
mutants of other languages are mostly junk. PIT's own filter drops the mutants
of a Groovy class in any case. The note counts each Kotlin or Scala class that
PIT skipped. The setting `pit_other_languages = true` mutates those classes
too. See [Code in other languages](java-build.md#code-in-other-languages).

## Slices

A large project can be tested one part at a time. A run can cover some
modules, some classes, or both:

- `--module <FOLDER>` runs PIT only on that module, relative to the target
  root. Use `.` for the root module. Repeat the option for more modules.
- `--classes <GLOB>` mutates only the classes that a PIT glob matches, such as
  `org.example.parser.*`. Repeat the option for more globs.

The settings `mutate_modules` and `mutate_classes` give a default slice. An
option replaces its setting for that run.

Each slice keeps its own runs, in `mutate/<SLICE>/` under the output folder.
The whole target uses `mutate/all/`. Another slice uses a folder named after a
short hash of its modules and classes, such as `mutate/slice-443f4ce4d133/`. A
run compares only with the last run of the same slice. So a run of one package
never reports the findings of another package as fixed. The run record
`run.json` gives the track and the slice.

## How it runs

PIT needs the compiled tests and their classpath. `forepass mutate` runs
ForePass's own Maven or Gradle build with tests. Maven compiles the tests with
`test-compile`, and writes each module's test-scope classpath. Gradle compiles
them with `testClasses`, and writes each project's test classpaths. The build
needs the grant `maven = "resolve"` or `gradle = "resolve"` in the target's
`forepass.toml`, as the [Java build](java-build.md) does.

A target that sets `java_build_command` builds with its own command instead.
For `forepass mutate`, ForePass sets the variable `FOREPASS_TESTS` to `true`.
The command then compiles the tests, and writes each module's test-scope
classpath to its classpath file, `forepass-classpath.txt` by default. ForePass
reads the test classes from `target/test-classes` or `build/classes/java/test`.
[Your own build for the tests](java-build.md#your-own-build-for-the-tests)
gives the files and an example.

JUnit 5 and later run on the JUnit Platform. A tool that runs the tests itself
needs the platform's launcher, and Surefire downloads it only while the tests
run. So the build copies `junit-platform-launcher`, at the version of the
target's own platform, under the same grant. JUnit 4 tests need no launcher.
When a copy fails, the summary of the Java build names the jar and Maven's
first error.

A project can name only `junit-jupiter-api` in its test dependencies. Surefire
then adds `junit-jupiter-engine` of the same version while the tests run, as
its documentation of the JUnit Platform says. The build copies that engine and
`junit-platform-engine` too, so PIT finds the tests.

PIT then runs once per module, in the self-built image
`forepass/pit:1.31.0-jdk25`, with no network, as a non-root user. It reads a
read-only copy of the build. A module that compiles for Java 22 to 25 runs on
JDK 25, and any other module on JDK 21.

The setting `pit_threads` sets its test threads, and its default is half the
host's processors. PIT counts a mutant whose tests run out of time as caught.
An overloaded host makes more tests run out of time, which hides weak tests.
On jsoup, 18 threads on 18 processors gave six times the timeouts of 4 threads.

The setting `pit_timeout_minutes` limits each module, and its default is 240
minutes. PIT reports a class when each of its mutants is done, so a module that
runs out of time keeps the classes that PIT finished. A large class can take
many minutes, and a slice of classes splits the work.

PIT runs the tests in the module's folder, as Surefire does, so a test can
open its files by a relative path.

PIT skips each failing test, and the note names it. A test that needs a network
or a container engine fails in PIT's container, such as a test that starts
Testcontainers. The setting `test_vm = true` runs the tests in ForePass's test
VM instead, where a test may start its own containers. See
[The test VM](test-vm.md).

PIT measures coverage without the failing tests. So in a module
with a skipped test, a `pit.no-coverage` finding says that no passing test
runs the line. A skipped test may run it. When no test of a module
passes, the module gives no finding per line. The note names the problem
instead.

The earlier findings of such a module count as "not checked", and not as
fixed. So do those of a module that ran out of time or did not compile. The
page [Run outputs](run-outputs.md) describes that count.

```sh
containers/pit/build.sh
```

The image builds on the approved Temurin 21 base. It also holds the Temurin 25
JDK, copied from the official Temurin 25 image and pinned by its digest.
It holds PIT 1.31.0, its
JUnit 5 plugin 1.2.3, and their dependencies from Maven Central. Each jar is
pinned by its SHA-256 and checked against its project's PGP key.

## The project's own PIT settings

ForePass reads the `pitest-maven` plugin's configuration from each module's
effective pom. For Gradle, it reads the settings of the `info.solidsoft.pitest`
plugin, whose `timeoutConstInMillis` is `timeoutConstant`. Per decision D36, it
honors the parts that describe the tests:

- `targetTests`, `excludedTestClasses`, `includedTestMethods`, and
  `excludedRunners`
- `excludedGroups` and `includedGroups`
- `timeoutConstant`, `timeoutFactor`, `jvmArgs`, and `argLine`

It adds the module's `mutators` to PIT's default set. It drops the parts that
leave code out, and the note names them: `targetClasses`, `excludedClasses`,
`excludedMethods`, `avoidCallsTo`, `features`, `maxMutationsPerClass`, and
`maxSurviving`.

With your own build command, ForePass runs no Maven of its own. It reads the
`pitest-maven` configuration from the module's `pom.xml` and its parent poms
instead. The nearest pom wins for each parameter, and the plugin's
`pluginManagement` counts too. ForePass reads no profile there, and no setting
of a Gradle build.

The Gradle plugin, at version 1.19.0, has no `excludedRunners`, `argLine`, or
`maxMutationsPerClass`. ForePass checked the plugin's settings on a planted
Gradle build.

## Suppressions

PIT skips a class or a method with an annotation named `DoNotMutate` or
`CoverageIgnore`, in any package. It also skips one named `Generated`, since
generated code has no test of its own. The suppression finder of
`forepass code` counts each `@DoNotMutate` and `@CoverageIgnore`.

With `--allow-inline-suppressions never` or `forepass`, PIT mutates the code
with either annotation. It still skips `@Generated` code.

## Settings

| Setting | Values | Default |
|---|---|---|
| `pit_no_coverage` | `true` or `false` | `true` |
| `pit_other_languages` | `true` or `false` | `false` |
| `pit_threads` | A whole number from 1 to 256 | Half the processors of the host, or of the test VM |
| `pit_timeout_minutes` | A number above 0 | `240` |
| `mutate_modules` | Module folders, relative to the target root | Every module |
| `mutate_classes` | PIT class globs | Every class |
| `test_vm` | `true` or `false` | `false` |

See [Configuration](configuration.md).
