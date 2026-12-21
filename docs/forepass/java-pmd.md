<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: d4fce0e1-df34-449a-b810-27548b770ee9
Created: 2026
-->

<!-- AGENT: User documentation for the PMD runner and its setting. -->

# PMD for Java

PMD 7.30.0 reads the target's Java source and reports likely defects. It reads
source, so it runs without a build. When the Java build stage compiled the
target, PMD also gets its classpath, so its typed rules can see the target's
types. See [Java build](java-build.md).

A finding's rule is `pmd.<category>.<rule>`, such as
`pmd.errorprone.EmptyCatchBlock`. The category and the rule name are PMD's
own, so PMD's page for that category describes the rule.

## The rules

PMD has 191 active Java rules in the five categories that ForePass uses:
"errorprone", "multithreading", "security", "bestpractices", and
"performance". Most of them are style or speed advice. On eight public Java
projects, all 191 gave 4,825 findings in main code and 17,088 in tests.

So ForePass runs 63 of them by default. Each one finds a defect that a row of
the ForePass taxonomy holds. On the same projects, the 63 gave 137 findings in
main code and 407 in tests. 28 of the 63 fired there, and their sampled
findings held up. The other 35 never fired there, so an image test plants a
true case for each, and checks that it fires.

| Row | What the rules find | Rules |
|---|---|---|
| T19-01, logic | A comparison with NaN, a broken null check, a jumbled loop counter, a switch that falls through, or a log message with the wrong arguments | 34 rules, such as `BrokenNullCheck`, `ComparisonWithNaN`, `ImplicitSwitchFallThrough`, `InvalidLogMessageFormat`, `UseLocaleWithCaseConversions`, and `CheckResultSet` |
| T05-10, hidden failure | An empty catch block, a `return` in `finally`, and an exception thrown in `finally` | `EmptyCatchBlock`, `ReturnFromFinallyBlock`, `DoNotThrowExceptionInFinally` |
| T08-12, resource | A stream, channel, socket, or JDBC object that is never closed | `CloseResource` |
| T08-10, memory | An uploaded file read fully into memory | `UseIOStreamsWithApacheCommonsFileItem` |
| T04-01, T04-09, T04-11, concurrency | Double-checked locking, a shared formatter or digest, a singleton that is not thread-safe, `notify()`, and `Thread.run()` | `DoubleCheckedLocking`, `UnsynchronizedStaticFormatter`, `AvoidMessageDigestField`, `NonThreadSafeSingleton`, `UseNotifyAllInsteadOfNotify`, `DontCallThreadRun` |
| T01-07 and T01-10, crypto | A hard-coded key or initialization vector | `HardCodedCryptoKey`, `InsecureCryptoIv` |
| T06-04, dead code | An unused variable, field, method, parameter, assignment, or label | The six `Unused...` rules, and `MissingStaticMethodInNonInstantiatableClass` |
| T06-09, deprecated API | A `sun.*` or `jdk.internal.*` API, `finalize()`, and a primitive wrapper constructor | `UnsupportedJdkApiUsage`, `AvoidCallingFinalize`, `PrimitiveWrapperInstantiation` |
| T10-02 and T10-09, tests | An assertion of a constant, and a test or set-up method that never runs | `UnnecessaryBooleanAssertion`, `JUnitJupiterTestNoPrivateModifier`, `JUnitSpelling`, `JUnitStaticSuite`, and two `UnitTestShouldUse...` rules |

`PMD_RULES` in `src/tool/forepass/normalizer/categories.py` lists each rule
with its row.

These rules are off by default, although a taxonomy row holds their defect.
Their sampled findings were mostly intended code:

- `CompareObjectsWithEquals` and `UseEqualsToCompareStrings`: each sampled
  `==` was a deliberate identity check.
- `ConstructorCallsOverridableMethod`: framework template classes do this by
  design.
- `UnitTestShouldIncludeAssert`: many tests assert in a helper method, or
  check that nothing throws.
- `WrongTestAnnotation`: it reports each JUnit 4 annotation unless it is told
  which frameworks a project uses.
- `DetachedTestCase` and `UnitTestShouldUseTestAnnotation`: they guess a test
  from a method name.
- `AvoidBranchingStatementAsLastInLoop`, `UnusedReturnValue`, and
  `SingletonClassReturningNewInstance`: each sampled finding was intended.

ForePass sets two rule properties:

- `EmptyCatchBlock` accepts a catch block that holds a comment. The comment
  explains why the block is empty.
- `CloseResource` checks a `java.io.Closeable` and the JDBC `Connection`,
  `Statement`, and `ResultSet`. The setting `pmd_close_resource_types`
  changes this list.

PMD's default for `CloseResource` is any `AutoCloseable`. That includes
objects that a framework owns. On a public Keycloak extension, built with its
classpath, PMD's default gave 59 findings and ForePass's list gave 2. On the
Keycloak quickstarts, they gave 21 and 6. Each
sampled finding of the default in main code was a false positive:

- a `KeycloakSession` from an authentication context
- an `EntityManager` from Keycloak's JPA provider
- a JAX-RS `Response` that an authenticator builds for the server to send

ForePass's list misses some real leaks, mostly in tests. Examples are a
Keycloak admin client from `Keycloak.getInstance`, a JAX-RS client `Client`, or
a `Response` that a client receives. It also misses an `ExecutorService` and a
`java.net.http.HttpClient`. To check such types, name them:

```toml
pmd_close_resource_types = [
  "java.io.Closeable", "java.sql.Connection", "java.sql.Statement", "java.sql.ResultSet",
  "org.keycloak.admin.client.Keycloak", "jakarta.ws.rs.client.Client",
]
```

The list replaces the default, so it names the default types too. The value
`["java.lang.AutoCloseable"]` gives PMD's own default.

## Levels

Nine rules report code that cannot do what it says, such as a null check
that cannot guard or a comparison with NaN. They are errors, so a new finding
fails a run. An image test plants a true case and a near miss for each, with
no classpath, and only the true case fires. None of them fired on the eight
public projects. These are `BrokenNullCheck`, `MisplacedNullCheck`,
`ComparisonWithNaN`, `JumbledIncrementer`, `ClassCastExceptionWithToArray`,
`CollectionTypeMismatch`, `IdempotentOperations`, `ReturnFromFinallyBlock`,
and `DoubleCheckedLocking`.

Each other rule is a warning. A rule of category 6 or 8 is a note, per the
setting `note_categories`. `EqualsNull` is a warning, because a test of the
`equals` contract calls `equals(null)` on purpose.

## More rules

The setting `pmd_extra_rules` adds PMD rules. An entry is a PMD Java category,
or one rule of it:

```toml
pmd_extra_rules = ["performance", "bestpractices/SystemPrintln"]
```

The categories are "bestpractices", "codestyle", "design", "documentation",
"errorprone", "multithreading", "performance", and "security". A whole
category keeps ForePass's properties for the default rules that it holds.

A misspelled rule name fails the PMD run, and the runner's note names it. Some
rules need a property that ForePass does not set, such as
`LoosePackageCoupling` in "design". PMD runs the other rules, and the runner's
note names each rule that did not run.

No taxonomy row holds an extra rule, so its category comes from its PMD
category:

| PMD category | ForePass category |
|---|---|
| errorprone | 19, logic correctness |
| multithreading | 4, concurrency correctness |
| security | 1, code security |
| bestpractices | 6, maintainability |
| performance | 8, performance and resource use |
| codestyle, design, documentation | 12, guide conformance |

## What PMD reads

PMD reads each `.java` file in the scan scope. It skips a file under a
`resources` folder of `src`, such as `src/test/resources`. Maven and Gradle
copy such a file and never compile it, so it is a fixture, such as a sample
project for a test. The runner's note counts these files.

A file that PMD cannot parse is named in the runner's note. PMD still checks
the other files. A report that ForePass cannot read fails the PMD run, so it
never counts as a clean result.

PMD reads the rule set that ForePass writes for each run. A rule set file in
the target changes nothing.

## The classpath

With a Java build, PMD gets the classpath and the classes of each module that
compiled, in one run. The runner's note says how many modules it used. Without
a build, or when no module compiled, the typed rules know only the JDK's types.
Some rules then miss defects. For example, `CloseResource` cannot tell that
a type of a library is a resource.

## Comments

PMD honors two forms:

- a `// NOPMD` comment on the line of the violation. Any words after the
  marker are its reason.
- a `@SuppressWarnings` annotation with `"PMD"`, `"PMD.<rule>"`, or `"all"`.
  PMD also honors the JDK's `"unused"`, `"serial"`, and `"fallthrough"` for
  the rules that they name.

The setting `inline_suppressions` decides whether PMD honors them. The
default, `always`, honors them. The modes `forepass` and `never` report each
suppressed violation, and its message says which form hid it.

In every mode, each such comment and annotation in a `.java` file is a
finding of rule `forepass.suppression-comment`. javac honors `"serial"`
and `"fallthrough"` for its own warnings, so that finding calls the
annotation a Java suppression, not a PMD one. A trailing `//` comment after the annotation is its reason. See
[Configuration](configuration.md).

A ForePass comment works too:

```java
// forepass:ignore pmd.errorprone.EmptyCatchBlock -- the stream is already closed
try { stream.close(); } catch (IOException e) { }
```

## Build the image

PMD has no official image. ForePass builds `forepass/pmd:7.30.0` from its own
Dockerfile:

```bash
containers/pmd/build.sh
```

The image is the Eclipse Temurin 21 image, pinned by digest. The build
downloads PMD's distribution from its GitHub release, and checks two things:

- its SHA-256
- its PGP signature, against the signing key of the PMD Release Signing Key,
  as PMD's page "Signed releases" lists it

The image keeps the whole distribution. PMD's copy and paste detector, CPD,
can use it for its languages later. Without the image, PMD is skipped, and the
runner's note says how to build it.

## Overlaps

SpotBugs and Error Prone find some of the same defects, such as an unclosed
resource. Per decision D40, each tool runs, and the merged view counts an issue
once when both report it at one line. The keys come with those tools, in #448
and #449.

## Run it

```bash
forepass code <FOLDER>
```
