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
the ForePass taxonomy holds. On the same projects, the 63 gave 144 findings in
main code and 427 in tests, with no classpath. 28 of the 63 fired there, and their sampled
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

ForePass sets properties of two rules:

- `EmptyCatchBlock` accepts a catch block that holds a comment. The comment
  explains why the block is empty.
- `CloseResource` counts a shutdown of a thread pool as a close, and skips
  objects that a framework owns. See [Unclosed resources](#unclosed-resources).

## Unclosed resources

`CloseResource` reports an object that holds a resource, such as a file, a
connection, or a thread pool, when the code does not close it. PMD expects the
close in a `finally` block or in a `try`-with-resources statement. This
example leaks a thread pool:

```java
ExecutorService pool = Executors.newFixedThreadPool(4);
pool.submit(task);
```

The rule checks PMD's own default types: any `java.lang.AutoCloseable`, and
the JDBC `Connection`, `Statement`, and `ResultSet`. So it finds a resource of
any library, not only of the libraries that ForePass knows. Many resources
are `AutoCloseable` but not `Closeable`, such as `ExecutorService` and
`java.net.http.HttpClient`.

ForePass changes two things, and each comes from an API's own contract:

- A shutdown of a thread pool counts as a close. The Javadoc of
  `ExecutorService` in Java 21 says: "An unused ExecutorService should be shut
  down to allow reclamation of its resources." So `shutdown()` and
  `shutdownNow()` release a pool, as `close()` does.

PMD matches such a method by its name alone, whatever the type. So a
`shutdown()` of another class, which may only set a flag, would hide an
unclosed stream. ForePass runs `CloseResource` twice. The first check skips
each thread pool, and counts only `close()`. The second check,
`CloseResourceExecutor`, checks each `ExecutorService`, and counts a shutdown
too. Its findings report as `CloseResource`.

A pool is any subtype of `ExecutorService`, such as your own subclass of
`ThreadPoolExecutor`. A third rule of ForePass's own, an XPath rule, reports
the place of each pool variable, and of each assignment to one. ForePass drops
each finding of the first check at such a place. No finding of the third rule
reaches a report.

If your setting `pmd_close_resource_types` names no pool type, neither the
second check nor the third rule runs. Then the first check checks each pool
that the setting covers, and a shutdown does not count.

An annotation with `"PMD.CloseResource"` hides a finding of either check. PMD
reports the second check's hidden finding as suppressed by XPath, and
ForePass counts it as a `@SuppressWarnings` annotation. The name
`"PMD.CloseResourceExecutor"` hides a thread pool finding too.
- An object that a framework owns is not reported. PMD's option
  `allowedResourceMethodPatterns` names methods that return such an object.
  PMD's own list holds the servlet streams and Mockito's mocks. ForePass keeps
  that list and adds the methods below.

| Method | Why the caller must not close the result | Source |
|---|---|---|
| `AbstractAuthenticationFlowContext#getSession()`, `RequiredActionContext#getSession()`, `KeycloakSessionUtil#getKeycloakSession()` | The session belongs to the request. Keycloak's `CloseSessionFilter` closes it when the request ends, and a second close throws an exception | `TransactionalSessionHandler.close` and `DefaultKeycloakSession.close` in Keycloak 26.8.3 |
| `ProviderEvent#getKeycloakSession()` | The code that sends the event owns its session | Same |
| `JpaConnectionProvider#getEntityManager()` | The provider closes its entity manager, and the session closes each provider | `DefaultJpaConnectionProvider.close` |
| The methods of `LoginFormsProvider`, and `UserAuthenticationIdentityProvider#performLogin` | Each one returns a page or a redirect that Keycloak sends to the browser | The two interfaces |
| `Response.ResponseBuilder#build()`, in `jakarta` and `javax` | An outgoing response has no entity input stream. `Response.close()` is for a response with an unread input stream, "typical for client-side scenarios" | The Javadoc of `Response.close()` in Jakarta RESTful Web Services 3.1.0 |

A `KeycloakSession` that the code creates itself is still reported, because
the code must close it. So is a JAX-RS `Response` that a client receives.

To add a method for another framework, use the setting
`pmd_close_resource_allowed_methods`. To change the types, use
`pmd_close_resource_types`. See [Configuration](configuration.md).

On seven public Java projects, built with their classpaths, and one Gradle
project without its classpath, the rule gave these counts:

| Project | PMD's default | ForePass's default | In main code |
|---|---|---|---|
| keycloak-orgs | 59 | 42 | 8 |
| Keycloak quickstarts | 21 | 16 | 10 |
| keycloak-restrict-client-auth | 0 | 0 | 0 |
| Apache Commons Lang | 49 | 32 | 3 |
| Apache Maven Resolver | 88 | 87 | 40 |
| Apache Maven Surefire | 154 | 150 | 19 |
| Spring PetClinic | 1 | 0 | 0 |
| Spring Web Services, without a classpath | 31 | 30 | 3 |

Each removed finding in the sample that was read was an object that a
framework owns, or a thread pool that the code shuts down. Every real leak in
that sample stays. Examples are a `FileOutputStream` in the quickstarts, and 38
Keycloak admin clients from `Keycloak.getInstance` that tests never close.

The rule still reports objects that the code passes on correctly. Examples are
an object that the code stores in a field, returns inside a wrapper, or takes
from a collection. PMD cannot follow such an object. `CloseResource` reports
to category 8, so each finding is a note by default, and a note does not fail
a run.

## Levels

Seven rules report code that cannot do what it says, such as a null check
that cannot guard or a comparison with NaN. They are errors, so a new finding
fails a run. An image test plants a true case and a near miss for each, with
no classpath, and only the true case fires. None of them fired on the eight
public projects. These are `BrokenNullCheck`, `MisplacedNullCheck`,
`ComparisonWithNaN`, `JumbledIncrementer`, `ClassCastExceptionWithToArray`,
`IdempotentOperations`, and `ReturnFromFinallyBlock`.

Each other rule is a warning. A rule of category 6 or 8 is a note, per the
setting `note_categories`. Three rules that look certain are warnings, because
they also report code that works:

- `EqualsNull`: a test of the `equals` contract calls `equals(null)` on
  purpose.
- `DoubleCheckedLocking`: the idiom is safe for an object whose fields are all
  final, per section 17.5 of the Java Language Specification. PMD reports it
  for a `String` field.
- `CollectionTypeMismatch`: `equals` can hold across unrelated classes. For
  example, `List.equals` holds for an `ArrayList` and a `LinkedList` with the
  same elements.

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

PMD stops when an entry of `pmd_extra_rules` names a rule that it does not
know. The message then names the entry that PMD's error mentions. It never
copies PMD's own text.

## What PMD reads

PMD reads each `.java` file in the scan scope. It skips a file under a
`resources` folder of `src`, such as `src/test/resources`. Maven and Gradle
copy such a file and never compile it, so it is a fixture, such as a sample
project for a test. The runner's note counts these files.

A file that PMD cannot parse is named in the runner's note. PMD still checks
the other files. A report that ForePass cannot read fails the PMD run, so it
never counts as a clean result.

PMD 7.30.0 cannot parse some valid `module-info.java` files. One kind gives a
`requires` directive both modifiers, such as `requires static transitive`,
as JUnit does. The other kind requires a module named
`transitive`, or one whose name starts with `transitive.`. The Java language
allows both, and javac compiles them. The note names each such file. PMD's
issue [7600](https://github.com/pmd/pmd/issues/7600) tracks the defect.

PMD reads the rule set that ForePass writes for each run. A rule set file in
the target changes nothing.

## The classpath

With a Java build, PMD gets the classpath and the classes of each module that
compiled, in one run. The runner's note says how many modules it used. Without
a build, or when no module compiled, the typed rules know only the JDK's types.
Some rules then miss defects. For example, `CloseResource` cannot tell that
a type of a library is a resource.

PMD reads the JDK's own types from JDK 21. When a module compiles for Java 22
to 25, the run reads them from JDK 25 instead, for each module.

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
annotation a Java suppression, not a PMD one. A trailing `//` comment after the annotation is its reason.

ForePass reads a `.java` file as Java does. An annotation counts only in code,
even when its `(` is on the next line. A `NOPMD` marker counts only in a
comment. So an annotation in a comment, and a `// NOPMD` inside a string or a
text block, are not suppressions. See
[Configuration](configuration.md).

A ForePass comment works too:

```java
// forepass:ignore pmd.errorprone.EmptyCatchBlock -- the stream is already closed
try { stream.close(); } catch (IOException e) { }
```

## Build the image

PMD has no official image. ForePass builds `forepass/pmd:7.30.0-jdk25` from its own
Dockerfile:

```bash
containers/pmd/build.sh
```

The image is the Eclipse Temurin 21 image, pinned by digest. It also holds
the Temurin 25 JDK, copied from the official Temurin 25 image and pinned by its
digest. The build downloads PMD's distribution from its GitHub release, and checks two things:

- its SHA-256
- its PGP signature, against the signing key of the PMD Release Signing Key,
  as PMD's page "Signed releases" lists it

The image keeps the whole distribution. PMD's copy and paste detector, CPD,
can use it for its languages later. Without the image, PMD is skipped, and the
runner's note says how to build it.

## Overlaps

SpotBugs and Error Prone find some of the same defects as PMD, such as an
unclosed resource or a comparison with NaN. Per decision D40, each tool runs,
and the merged view counts an issue once when they report it at one line.
[SpotBugs for Java](java-spotbugs.md#overlaps-with-pmd) lists each PMD rule and
its SpotBugs pattern.
[Error Prone for Java](java-errorprone.md#overlaps-with-pmd-and-spotbugs) lists
each Error Prone check with its PMD rule and its SpotBugs pattern.
[Infer for Java](java-infer.md#overlaps-with-spotbugs-and-pmd) lists Infer's
leak with `CloseResource`.

## Run it

```bash
forepass code <FOLDER>
```
