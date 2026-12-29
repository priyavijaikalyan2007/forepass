<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 0d6b3f82-9e41-4c75-a2d8-5f1c7e93b604
Created: 2026
-->

<!-- AGENT: User documentation for the Error Prone runner, its javac pass, javac's deprecation lint, and its settings. -->

# Error Prone for Java

Error Prone 2.54.0 is a plugin of the Java compiler. It checks the code while
javac compiles it, and reports likely defects. ForePass runs it in its own
javac pass over each module that the Java build compiled, so it runs only
after the Java build stage. See [Java build](java-build.md). The same pass
runs NullAway 0.14.4, which [NullAway for Java](java-nullaway.md) describes,
and javac's own deprecation warnings.

A finding's rule is `errorprone.<check>`, such as
`errorprone.ReferenceEquality`. The check is Error Prone's own name, which the
Error Prone page "Bug patterns" describes. A deprecation warning's rule is
`javac.deprecation`, or `javac.removal` for an API that its authors mark for
removal.

## The checks

Error Prone 2.54.0 has 654 built-in checks. ForePass runs the 497 that the
authors enable by default: 187 at their level "error" and 310 at "warning". It
runs none of the 157 that are off by default, which include each check at the
level "suggestion".

On seven public Java projects, the same seven as for SpotBugs, this set gave 1,230 findings in main code.
Each check takes the level of its ForePass category, so 1,136 are notes and
94 are warnings. None is an error.

| Project | Warnings | Notes |
|---|---|---|
| Apache Commons Lang | 30 | 373 |
| Apache Maven Resolver | 37 | 441 |
| Apache Maven Surefire | 0 | 24 |
| keycloak-orgs | 14 | 141 |
| Keycloak quickstarts | 6 | 136 |
| keycloak-restrict-client-auth | 1 | 15 |
| Spring PetClinic | 6 | 6 |

Most notes come from a few checks. `MissingOverride` gave 183, `MissingSummary`
124, `InlineMeSuggester` 107, and `ReferenceEquality` 101. javac's deprecation
warnings gave 63. Maven Resolver declares 704 Javadoc tags of its own, and the
pass omitted the findings for them, as the section "Javadoc checks" explains.
The setting `errorprone_skip` omits a check.

## Categories and levels

Error Prone's own level says how sure a check is, not what kind of defect it
finds. So ForePass gives each check a taxonomy row and a category, and the
category sets the level. A category of 6 or 8 is a note, per the setting
`note_categories`.

| ForePass category | Default checks | Level |
|---|---|---|
| 19, logic correctness | 192 | Warning |
| 6, maintainability | 201 | Note |
| 10, test and documentation quality | 31 | Warning |
| 4, concurrency correctness | 25 | Warning |
| 8, performance and resource use | 20 | Note |
| 11, input handling | 20 | Warning |
| 1, code security | 4 | Warning |
| 5, contracts and interfaces | 3 | Warning |
| 18, accessibility | 1 | Warning |

Error Prone's check for a missing `@Override`, `MissingOverride`, and its
other style checks are category 6. A check that Error Prone rates "error" can
still be category 6, when its defect makes code hard to read but not wrong. An
example is `UnicodeInCode`, a character outside ASCII in code.

Three checks report code that cannot do what it says. They are errors, so a new
finding fails a run. An image test plants a true case and a near miss for
each, and only the true case gives an error:

- `EqualsNaN`, a comparison with NaN, which is always false
- `SelfAssignment`, a value assigned to itself
- `InfiniteRecursion`, a method that always calls itself

Three checks that look certain are warnings, because they also report code
that works. An image test plants such code for each:

- `DoubleCheckedLocking`, double-checked locking on a field that is not
  volatile. The idiom is safe for an object whose fields are all final, per
  section 17.5 of the Java Language Specification.
- `EqualsIncompatibleType` and `CollectionIncompatibleType`, `equals` or a
  collection call between types that look unrelated. `equals` can hold across
  types, as `List.equals` does for two kinds of list.

## Taxonomy rows

Each finding names its row in the SARIF property `forepass/row`. An image test
checks that each check of the image has a row in its category.

| Checks | Row |
|---|---|
| Most logic checks, such as `ReturnValueIgnored` and `ArrayEquals`, and NullAway | T19-01, logic defect |
| `GuardedBy`, `DoubleCheckedLocking`, `DateFormatConstant` | T04-01, data race |
| `FutureReturnValueIgnored` | T04-05, task that the code never awaits |
| `DeadThread`, `WaitNotInLoop`, `InterruptedInCatchBlock` | T04-11, concurrency protocol defect |
| `SynchronizeOnNonFinalField`, `LockOnBoxedPrimitive` | T04-13, wrong kind of lock |
| `EmptyCatch`, `Finally` | T05-10, exception caught and discarded |
| `DuplicateBranches` | T06-01, repeated code |
| `DeeplyNested` | T06-03, nesting depth above the limit |
| `UnusedMethod`, `UnusedVariable` | T06-04, dead code |
| `UnnecessaryParentheses`, `ExtendsObject` | T06-05, excess code |
| `InlineMeInliner`, `BoxedPrimitiveConstructor`, javac's deprecation warnings | T06-09, deprecated API |
| `MutablePublicArray`, `ImmutableEnumChecker` | T06-10, internal state that other code can change |
| `AlreadyChecked`, `BadInstanceof` | T06-12, redundant check |
| `EqualsGetClass`, `ComparableAndComparator` | T06-13, object method that breaks its contract |
| `CatchAndPrintStackTrace` | T06-14, error handling too broad or missing |
| `HidingField`, `BadImport` | T06-15, misleading name |
| `ReferenceEquality`, `OperatorPrecedence`, and other confusing code | T06-16, maintainability defect that no other row holds |
| `MissingSummary`, `InvalidParam`, `InvalidBlockTag`, and the other Javadoc checks | T06-17, malformed documentation comment |
| `MustBeClosedChecker`, `StreamResourceLeak` | T08-12, resource never released |
| `ClassCanBeStatic`, `BoxingComparator` | T08-14, avoidable work |
| `DuplicateAssertion` | T10-02, test that asserts a constant |
| `JUnit4TestNotRun`, `AssertionFailureIgnored` | T10-09, assertion that never runs |
| `NarrowingCompoundAssignment`, `ConstantOverflow` | T11-04, lossy conversion |
| `DefaultCharset` | T11-08, text rules that differ by case or culture |
| `JavaTimeDefaultTimeZone`, `InvalidTimeZoneID` | T11-09, date values and time zones |
| `BanJNDI` | T01-06, unsafe deserialization |
| `UnicodeDirectionalityCharacters` | T01-41, code security defect that no other row holds |
| `OutlineNone` | T18-05, element that a keyboard cannot reach |

Row T06-17 was added for Error Prone on 21 December 2026. Some rows hold only
checks that are off by default, so ForePass never reports them.

## Javadoc checks

The Javadoc checks are notes in row T06-17. A Maven project can declare its own
block tags for the Javadoc tool, in the `tags` of `maven-javadoc-plugin`. Error
Prone's `InvalidBlockTag` reports such a tag as unknown. So ForePass reads the
declared tags from the effective model and from each `pom.xml`, and omits
these findings. The runner's note counts them.

## Deprecated calls

The pass enables javac's deprecation warnings with `-Xlint:deprecation`. A
call to a deprecated API is a finding of rule `javac.deprecation`, and one to
an API marked for removal is `javac.removal`. Both are notes in row T06-09. The
value `"deprecation"` of `errorprone_skip` omits both.

## How the pass compiles

ForePass's own Maven build runs javac through a small wrapper, which copies
javac's arguments into the work folder. Its Gradle build writes the same
options from each compile task, with an init script. So the pass knows each
module's options, such as its release, its annotation processors, and their
options. The pass then
compiles each module's main code again, with these options and with Error Prone
added. It writes its classes to its own folder, not to the build's.

The pass changes some options:

- It drops options that stop the build or hide warnings, such as `-Werror`,
  `-nowarn`, and `-Xlint`.
- It replaces a target's own Error Prone argument with its own. Per decision
  D36, it keeps the target's flags that add checks or describe the code, and
  drops the flags that hide findings. So it also runs each check that the
  target enables, and NullAway takes the packages that the target's own
  NullAway options name.
- The runner's note names the checks that the target's own flags disable, and
  the pass still runs them. The setting `errorprone_skip` disables them for
  ForePass too. The note also names the target's other flags that the pass
  does not use, such as `-XepExcludedPaths`.
- It drops the target's own Error Prone and NullAway jars from the processor
  path, and puts the image's jars first.
- It raises javac's limit of 100 errors and 100 warnings.

Some builds pass no arguments to the wrapper. A POM that sets the compiler's
`fork` to `false` keeps javac inside Maven, so no record exists. Apache Commons
Lang does this. Your own build, from `java_build_command`, does not use the
wrapper either. The pass then compiles each source folder of the module
against its classes and classpath, with the module's release. The runner's
note counts these modules.

A finding in generated code, such as a class that an annotation processor
writes, is omitted, and the note counts these findings. A finding in a file
out of the scan scope is omitted too. The note names a compile error in the
pass by javac's message key, its file, and its line, and a crash by its
exception's class. A module whose pass crashed, or whose record does not parse,
counts as not checked. When no module finishes its pass, the run fails, so it
never counts as a clean result.

javac 21 runs the pass. A module whose release is above 21 compiles with
javac's default release, and one below 8 compiles at release 8. This holds for
a recorded call and for a module without one.

## Settings

| Setting | Values | Default |
|---|---|---|
| `errorprone_skip` | Error Prone checks to omit, `"NullAway"`, or `"deprecation"` | None |
| `nullaway_annotated_packages` | Java packages for NullAway to check | Found from the code |
| `errorprone_suppressions` | `"honored"` or `"everywhere"`, where the suppression check counts the pass's `@SuppressWarnings` values | `"honored"` |

```toml
errorprone_skip = ["InvalidBlockTag", "UnnecessaryParentheses", "deprecation"]
```

ForePass checks each name of `errorprone_skip` against the check list of the
pinned Error Prone. A name that is not a check fails the Error Prone run, and
the runner's note names it. See [NullAway for Java](java-nullaway.md) for the
second setting.

## Comments

Error Prone honors a `@SuppressWarnings` annotation that names a check, or one
of the check's other names. A comment after the annotation can give a reason:

```java
@SuppressWarnings("ReferenceEquality") // the cache interns each key
boolean same(String a, String b) { return a == b; }
```

In the inline mode `always`, Error Prone honors these annotations. In the modes
`forepass` and `never`, ForePass passes `-XepIgnoreSuppressionAnnotations`, so
Error Prone reports the code, and the runner's note says so. NullAway checks
its own `@SuppressWarnings` names in every mode, as
[NullAway for Java](java-nullaway.md#comments) explains.

In every mode, each such annotation is a finding of rule
`forepass.suppression-comment`, in the code that the pass compiles. A reason
turns the finding from a warning into a note.

The pass compiles main code only. So by default an annotation in a test, or in
a module that did not compile, is not a finding. The runner's note counts
these annotations. The setting `errorprone_suppressions = "everywhere"` counts
them in every Java file. A value that PMD also honors, such as `"unused"`,
counts in every Java file either way. See [Configuration](configuration.md).

## Overlaps with PMD and SpotBugs

Error Prone, PMD, and SpotBugs find some of the same defects. Per decision
D40, all three run, and the merged view counts an issue once when they report
it at one line. An image test plants each pair, and checks that Error Prone
reports it at the line of the other tools.

These checks report exactly one defect, so a suppression or an accepted risk
of one covers the others:

| Error Prone check | PMD rule | SpotBugs pattern |
|---|---|---|
| `EqualsNull` | `EqualsNull` | `EC_NULL_ARG` |
| `EqualsNaN` | `ComparisonWithNaN` | `FE_TEST_IF_EQUAL_TO_NOT_A_NUMBER` |
| `SelfAssignment` | `IdempotentOperations` | `SA_FIELD_SELF_ASSIGNMENT`, `SA_LOCAL_SELF_ASSIGNMENT` |
| `FallThrough` | `ImplicitSwitchFallThrough` | `SF_SWITCH_FALLTHROUGH` |
| `StringCaseLocaleUsage` | `UseLocaleWithCaseConversions` | `DM_CONVERT_CASE` |
| `InfiniteRecursion` | None | `IL_INFINITE_RECURSIVE_LOOP` |
| `DoubleCheckedLocking` | None | `DC_DOUBLECHECK` |

In the other pairs, one side also reports other defects. The merged view
counts the issue once, but a suppression of one does not cover the others:

| Error Prone check | PMD rule | SpotBugs pattern |
|---|---|---|
| `LoopConditionChecker` | `JumbledIncrementer` | `IL_INFINITE_LOOP` |
| `CollectionIncompatibleType` | `CollectionTypeMismatch` | `GC_UNRELATED_TYPES` |
| `EqualsIncompatibleType` | None | `EC_UNRELATED_TYPES` |
| `BoxedPrimitiveConstructor` | `PrimitiveWrapperInstantiation` | `DM_NUMBER_CTOR` |
| `BigDecimalLiteralDouble` | `AvoidDecimalLiteralsInBigDecimalConstructor` | `DMI_BIGDECIMAL_CONSTRUCTED_FROM_DOUBLE` |
| `EqualsHashCode` | `OverrideBothEqualsAndHashcode` | `HE_EQUALS_USE_HASHCODE` |
| `UnusedVariable` | `UnusedAssignment` | `DLS_DEAD_LOCAL_STORE` |
| `StaticAssignmentInConstructor` | `AssignmentToNonFinalStatic` | `ST_WRITE_TO_STATIC_FROM_INSTANCE_METHOD` |
| `NonOverridingEquals` | `SuspiciousEqualsMethodName` | `EQ_SELF_USE_OBJECT` |
| `GuardedBy` | None | `IS2_INCONSISTENT_SYNC`, `UG_SYNC_SET_UNSYNC_GET` |
| `NullAway` | None | `NP_NULL_ON_SOME_PATH`, `NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE` |

Infer joins the last two groups with its
race and null dereference. The image test plants a case of each check, with
Error Prone's `@GuardedBy` and JSpecify's `@NullMarked`, at the line of SpotBugs. See
[Infer for Java](java-infer.md#overlaps-with-spotbugs-and-pmd).

Each group keeps one ForePass category, so Error Prone's check takes the
category of the PMD rule or the SpotBugs pattern. Two checks fire at a planted
pair but do not merge, because they report other code too. `DoNotCall` reports
a call to any method marked `@DoNotCall`, such as `Thread.run`. The removal
warning reports any API marked for removal, such as `finalize`.

## The image

ForePass builds the image `forepass/errorprone:2.54.0-jdk25` from
`containers/errorprone/`, on the same Temurin JDK 21 image as its other Java
tools. The image also holds the Temurin 25 JDK, copied from the official
Temurin 25 image and pinned by its digest. A javac call whose release, source,
or target is 22 to 25 compiles on JDK 25, in a container of its own. Any other
call compiles on JDK 21. The summary counts the modules that compiled on
JDK 25.

The build checks each jar from Maven Central by SHA-256 and by its PGP
signature:

| Jar | Version | Signer |
|---|---|---|
| Error Prone | 2.54.0 | The Error Prone release key |
| EISOP's Dataflow Framework, for Error Prone | 3.41.0-eisop1 | Werner Dietl's key |
| NullAway | 0.14.4 | The Uber Open Source Program key |
| Checker Framework's Dataflow Framework and qualifiers, for NullAway | 4.3.1 | The Checker Framework release key |
| JSpecify | 1.0.1 | Chris Povirk's key |

The container runs as an unprivileged user, with no network. It mounts the
build's work folder read only, and not the target.
