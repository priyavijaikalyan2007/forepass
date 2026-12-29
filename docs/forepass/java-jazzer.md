<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 0cbfb937-bcc1-4f81-96b9-f940de613bbe
Created: 2026
-->

<!-- AGENT: User documentation for `forepass fuzz`, Jazzer, its fuzz tests, its findings, its state, and its settings. -->

# Fuzz testing with Jazzer

Jazzer is a coverage-guided fuzzer for Java. A fuzz test feeds generated input
to one method and watches for a failure. Jazzer learns from the code that each
input runs, so each try can reach a deeper path. It finds a parser that fails
on a rare byte, or a loop that never ends. It also finds input that reaches a
dangerous call, such as a shell command.

Jazzer runs in its own command, `forepass fuzz`, and not in `forepass code`.
A fuzz test has no natural end, so ForePass stops each one at a time limit, 5
minutes by default. A project with 12 fuzz tests takes about an hour. Jazzer
runs by default in `forepass fuzz`.

```bash
forepass fuzz <FOLDER>
forepass fuzz <FOLDER> --module core
forepass fuzz <FOLDER> --classes 'org.example.parser.*'
```

## Fuzz tests

ForePass does not write fuzz tests. It finds the ones that your project holds,
in the compiled main and test classes of each module. Jazzer supplies the
marker, so ForePass reads two forms:

- A method with Jazzer's JUnit annotation `@FuzzTest`, from the
  `com.code-intelligence:jazzer-junit` package. An annotation of your own that
  carries `@FuzzTest` counts too.
- A class with a `public static void fuzzerTestOneInput(...)` method, Jazzer's
  own harness form. It needs no Jazzer dependency when it takes a `byte[]`.

```java
class ParserFuzzTest {
    @FuzzTest
    void parse(byte[] data) {
        Parser.parse(data);
    }
}
```

A `@FuzzTest` method can take typed parameters, such as a `String`. Jazzer
then passes `null` too, unless the parameter carries Jazzer's `@NotNull`. So a
method that does not expect `null` gives a `NullPointerException` finding.

## What it reports

Each fuzz test can give several findings, one for each distinct failure.

| Rule | Level | Category | Meaning |
|---|---|---|---|
| `jazzer.crash` | Warning | 11, row T11-01 | The method throws an exception that the fuzz test does not catch. |
| `jazzer.timeout` | Warning | 11, row T11-01 | One input runs past the time limit of one input, such as a loop that does not end. |
| `jazzer.out-of-memory` | Warning | 11, row T11-01 | One input uses more memory than the limit. |

Jazzer reports a `StackOverflowError` and an `OutOfMemoryError` as a
low-severity issue, with the JVM option that reproduces it. ForePass reports
them as a crash and as an out-of-memory input, and not as a bug detector
finding.
| `jazzer.security-issue` | Error or warning | 1 | One of Jazzer's bug detectors fires. |

A finding sits on the first stack frame in your source folders. That is the
line in your code where the failure starts, and not a line of the JDK or a
library. A failure whose stack has no frame in your code gives no finding,
and the note counts it. The message names up to three frames of your code in
the stack, since the fault can sit in a caller. An example is a fuzz test
that passes a bad length to a method that checks its arguments.

Jazzer's bug detectors run by default. Each one watches a dangerous call and
fires when generated input controls it. The level follows Jazzer's severity:
critical and high give an error, and medium and low give a warning. ForePass
gives the finding the row of the taxonomy that matches the detector:

| Finding | Row |
|---|---|
| SQL injection | T01-01 |
| OS command injection | T01-03 |
| File path traversal | T01-04 |
| Server-side request forgery | T01-05 |
| Script engine injection | T01-17 |
| Remote code execution | T01-17 |
| Regular expression injection | T01-18 |
| LDAP injection | T01-28 |

Jazzer reports remote code execution when generated input makes the code load
Jazzer's own bait class. Deserialization, a reflective call, or an expression
language payload can load it. A template injection payload runs a command, so
it gives an OS command injection finding. The other findings, such as XPath
injection and remote JNDI lookup, have no row.

When a fuzz test does not start, the summary names the class of the exception
and of its cause, such as `java.lang.NoSuchMethodError`. It never copies their
text, which can quote your code or a fuzz input.

## The steps of each fuzz test

ForePass runs three steps for each fuzz test, each in a hardened container:

1. It replays each failing input that an earlier run stored. An input that
   still fails gives a finding. An input that passes now moves into the corpus,
   and the note counts it as fixed. A replay passes only when Jazzer ran the
   input to the end. When a replay does not run, such as when the fuzz test
   fails to start, each stored input stays, and the fuzz test stops there.

   The run then counts the fuzz test's earlier findings as "not checked", and
   not as fixed. The page [Run outputs](run-outputs.md) describes that count.
2. It fuzzes for the time limit. Jazzer skips the failures of step 1, so the
   time goes to new failures.
3. It replays each new failing input on its own. An input that fails again
   gives a finding, and ForePass stores it. An input that does not fail again is
   dropped, and the note counts it. An input whose replay does not run is
   stored for the next run.

libFuzzer stops a fuzz test at its first timeout, and when the process passes
the memory limit. The note names each fuzz test that stopped early. A failing
exception does not stop it, and Jazzer goes on to look for more failures, up
to 100. A Java heap error is such an exception, since the JVM's heap is three
quarters of the memory limit.

## The fuzz state

The fuzz state lives in `fuzz/state/` under the output folder:

- `fuzz/state/inputs/<CLASS>/<METHOD>/` holds each failing input. A finding
  names the input's path, so you can replay it. The file name is the failure's
  kind and the SHA-1 of its bytes, such as `crash-104aa720...`.
- `fuzz/state/corpus/.cifuzz-corpus/<CLASS>/<METHOD>/` holds the corpus, the
  inputs that reached new code. Each run starts from the corpus of the last
  one, so a short run builds on the progress of earlier runs.

Each slice shares the fuzz state. For a `fuzzerTestOneInput` harness, the
method folder is `fuzzerTestOneInput`.

Your project can commit a corpus in `.cifuzz-corpus` in a module folder.
ForePass copies its files into its own corpus, as seeds. It skips links and
files over 1 MB.

To replay a stored input with your own build, pass its path to a Jazzer run of
the fuzz test. For a `@FuzzTest`, copy the input into the fuzz test's inputs
folder, such as `src/test/resources/org/example/ParserFuzzTestInputs/parse/`.
Jazzer's regression mode then runs it as a test.

## Slices

A run can cover some modules, some fuzz test classes, or both:

- `--module <FOLDER>` runs only the fuzz tests of that module, relative to the
  target root. Use `.` for the root module. Repeat the option for more modules.
- `--classes <GLOB>` runs only the fuzz tests whose class the glob matches,
  such as `org.example.parser.*`. A `*` matches any run of characters. Repeat
  the option for more globs.

The settings `fuzz_modules` and `fuzz_classes` give a default slice. An option
replaces its setting for that run.

Each slice keeps its own runs, in `fuzz/<SLICE>/` under the output folder. The
whole target uses `fuzz/all/`, and another slice uses a folder named after a
short hash of its modules and classes. A run compares only with the last run of
the same slice. The run record `run.json` gives the track and the slice.

## How it runs

Jazzer needs the compiled tests and their classpath. `forepass fuzz` runs
ForePass's own Maven or Gradle build with tests, as
[`forepass mutate`](java-pit.md) does. It needs the grant `maven = "resolve"`
or `gradle = "resolve"` in the target's `forepass.toml`, as the
[Java build](java-build.md) does.

A target that sets `java_build_command` builds with its own command instead.
For `forepass fuzz`, ForePass sets the variable `FOREPASS_TESTS` to `true`. The
command then compiles the tests, and writes each module's test-scope classpath
to its classpath file, `forepass-classpath.txt` by default. ForePass reads the
test classes from `target/test-classes` or `build/classes/java/test`.
[Your own build for the tests](java-build.md#your-own-build-for-the-tests)
gives the files and an example.

A `@FuzzTest` runs on the JUnit Platform. The build adds the JUnit jars that
Surefire adds while the tests run. These are the platform launcher, and the
Jupiter engine for a project that names only `junit-jupiter-api`. See
[Mutation testing with PIT](java-pit.md).

Jazzer runs in the self-built image `forepass/jazzer:0.30.0-jdk25`, with no
network, as a non-root user, with a read-only root and no Linux capabilities.
It reads a read-only copy of the build. It writes only to its scratch folder and to the
fuzz state. A fuzz test of a module that compiles for Java 22 to 25 runs on
JDK 25, and any other on JDK 21.

A fuzz test that starts its own containers, such as with Testcontainers, fails
in that container, since no container gets your engine's socket. The setting
`test_vm = true` runs each fuzz test in ForePass's test VM instead, as it does
for PIT. ForePass sends each step the fuzz test's corpus and stored inputs, and
brings back the corpus and the new failing inputs. See
[The test VM](test-vm.md).

Once a fuzz test runs, Jazzer reports each network connection that it makes as
Server Side Request Forgery, unless the test allows that connection. So a fuzz
test that talks to its own container allows that address, with Jazzer's
`BugDetectors` API:

```java
try (SilentCloseable allowed = BugDetectors.allowNetworkConnections(
        (host, port) -> host.equals(postgres.getHost()) && port == postgres.getMappedPort(5432))) {
    Store.count(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
}
```

The allowance is part of your test, and it describes what the test expects, so
ForePass keeps it. A connection that no allowance covers stays a finding.

Jazzer runs in the module's folder, as Surefire runs tests, so a fuzz test can
open its files by a relative path. The corpus folder mounts at
`.cifuzz-corpus` in the module folder, where JUnit's Jazzer keeps it.

Jazzer unpacks its native driver into the JVM's temporary folder and loads it.
So the Jazzer container mounts `/tmp` with programs allowed to run. Every other
ForePass container mounts `/tmp` with them forbidden. The exception holds for
the Jazzer container only.

The JVM gets three quarters of the memory limit as its heap. The rest leaves
room for the JVM itself, so a large heap does not give a false out-of-memory
finding.

ForePass runs the fuzz tests one at a time, so a run takes about the number of
fuzz tests times `fuzz_minutes`, plus the replays.

```sh
containers/jazzer/build.sh
```

The image builds on the approved Temurin 21 base. It also holds the Temurin 25
JDK, copied from the official Temurin 25 image and pinned by its digest.
It holds Jazzer 0.30.0,
`jazzer-api`, and `jazzer-junit` from Maven Central. Each jar is pinned by its
SHA-256 and checked against the PGP key that Jazzer's README names, of
fingerprint `D233B6C6E7EDC0866D486C166054D87C226DFDC2`.

## Your project's own Jazzer

ForePass runs its own Jazzer 0.30.0. It removes your project's `jazzer`,
`jazzer-api`, and `jazzer-junit` jars from the classpath, and the note names
the version that your project uses. A fuzz test written for an older Jazzer
can fail to start with 0.30.0. The note then gives the error and its cause.

JUnit reads Jazzer's parameters from `src/test/resources/junit-platform.properties`,
as `jazzer.<PARAMETER>`. Maven copies the file into the test classes, and
Gradle into `build/resources/test`. JUnit reads the first such file on the
classpath, and so does ForePass. Per decision D36, ForePass honors the parameters that
describe the fuzz test, such as `jazzer.instrument` and `jazzer.custom_hooks`.
It replaces the ones that hide findings, and the note names them:

- `jazzer.ignore`, which skips failures by their deduplication tokens
- `jazzer.keep_going`
- `jazzer.disabled_hooks`, which turns bug detectors off
- `jazzer.instrumentation_excludes` and `jazzer.custom_hook_excludes`
- `jazzer.autofuzz_ignore` and `jazzer.hooks`

ForePass sets its own time limit, which replaces a `maxDuration` of
`@FuzzTest`.

## Settings

| Setting | Values | Default |
|---|---|---|
| `fuzz_minutes` | A number above 0 | `5` |
| `fuzz_input_seconds` | A whole number from 1 to 3600 | `25` |
| `fuzz_memory_mb` | A whole number from 1024 to 65536 | `2560` |
| `fuzz_modules` | Module folders, relative to the target root | Every module |
| `fuzz_classes` | Class name globs | Every fuzz test |

The defaults of `fuzz_input_seconds` and `fuzz_memory_mb` are the limits of
OSS-Fuzz. OSS-Fuzz reports an input that takes more than about 25 seconds or
2.5 GB of memory.

See [Configuration](configuration.md).
