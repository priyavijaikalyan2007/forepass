<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 9a216ed3-41b4-42bd-b426-83411ecea7c6
Created: 2026
-->

<!-- AGENT: User documentation for the SpotBugs runner, with Find Security Bugs, and its settings. -->

# SpotBugs for Java

SpotBugs 4.10.5 reads the class files of the target and reports likely
defects. ForePass runs it with the Find Security Bugs 1.14.0 plugin, which
adds security checks. SpotBugs reads compiled code, so it runs only after the
Java build stage compiles the target. See [Java build](java-build.md).

A finding's rule is `spotbugs.<category>.<pattern>`, such as
`spotbugs.correctness.NP_ALWAYS_NULL`. The category is SpotBugs' own, in lower
case. The pattern is SpotBugs' bug pattern, which the SpotBugs page "Bug
descriptions" describes. Each Find Security Bugs pattern is in the category
`security`, and the Find Security Bugs site describes it.

## The patterns

SpotBugs 4.10.5 has 518 bug patterns, and Find Security Bugs 1.14.0 has 144.
ForePass runs the set that the authors enable by default. It uses SpotBugs'
default confidence threshold, "medium", and its default effort.

On eight public Java projects, this set gave 1111 findings in main code. Each
category takes the level of its ForePass category, so 913 are notes and 198 are
warnings. None is an error. On the seven Maven projects, none is an error at
the low threshold with the "max" effort either. Spring Web Services builds with
Gradle, through
[ForePass's own Gradle build](java-build.md#forepasss-own-gradle-build).

| Project | Warnings | Notes |
|---|---|---|
| Apache Commons Lang | 21 | 105 |
| Apache Maven Resolver | 86 | 357 |
| Apache Maven Surefire | 9 | 10 |
| keycloak-orgs | 6 | 161 |
| Keycloak quickstarts | 11 | 40 |
| keycloak-restrict-client-auth | 0 | 7 |
| Spring PetClinic | 7 | 5 |
| Spring Web Services | 58 | 228 |

646 of the 1111 come from SpotBugs' category "malicious code". Most are
`EI_EXPOSE_REP` and `EI_EXPOSE_REP2`: a method returns, or stores, a mutable
object that a caller can change. Another 170 are `CT_CONSTRUCTOR_THROW`, which
guards against an attack through a finalizer. Both are notes. The setting
`spotbugs_skip` omits them.

## Categories and levels

| SpotBugs category | ForePass category | Level |
|---|---|---|
| CORRECTNESS | 19, logic correctness | Warning |
| MT_CORRECTNESS | 4, concurrency correctness | Warning |
| SECURITY | 1, code security | Warning |
| I18N, EXPERIMENTAL, NOISE | 19, logic correctness | Warning |
| MALICIOUS_CODE, BAD_PRACTICE, STYLE | 6, maintainability | Note |
| PERFORMANCE | 8, performance and resource use | Note |

A category of 6 or 8 is a note, per the setting `note_categories`. Some
patterns take another category, because the taxonomy places their defect there:

- A null dereference on some path, which SpotBugs files under style, is
  category 19. Examples are `NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE` and
  `NP_DEREFERENCE_OF_READLINE_VALUE`.
- A self-assignment, a switch case that falls through, and `equals` without
  `hashCode` are category 19, as PMD's rules for them are. So are `compareTo`
  without `equals` and a write to a static field from an instance method.
- A clone or serializable class that breaks its contract, and two identical
  branches, are category 19, as PMD's rules for them are. Examples are
  `CN_IDIOM_NO_SUPER_CALL`, `SE_BAD_FIELD`, and `DB_DUPLICATE_BRANCHES`. So is
  an assertion with a side effect, `ASE_ASSERTION_WITH_SIDE_EFFECT`.
- A dropped exception, `DE_MIGHT_IGNORE` or `DE_MIGHT_DROP`, is category 5,
  as PMD's `EmptyCatchBlock` is. A call to `sun.misc.Unsafe`,
  `UNS_UNSAFE_CALL`, is category 6, as PMD's `UnsupportedJdkApiUsage` is.
- A stream or a JDBC object that is never closed is category 8, as PMD's
  `CloseResource` is. Examples are `OS_OPEN_STREAM` and
  `OBL_UNSATISFIED_OBLIGATION`.
- An uncalled private method, an unread or unused field, and a constructor of
  a primitive wrapper are category 6, as PMD's rules for them are.
- `ENTITY_LEAK`, a stored entity in a response, is category 5.
  `INFORMATION_EXPOSURE_THROUGH_AN_ERROR_MESSAGE` is category 9.
  `PERMISSIVE_CORS` is category 2.
- A lock on an object that other code can reach, `USO_*` and `USBC_*`, is
  category 4. A check made before the value changes, such as
  `NORMALIZATION_AFTER_VALIDATION`, and `BAD_HEXA_CONVERSION` are category 11.

Six patterns report code that cannot do what it says. They are errors, so a
new finding fails a run. An image test plants a true case and a near miss for
each, and only the true case gives an error:

- `NP_ALWAYS_NULL`, a null value that the code dereferences
- `FE_TEST_IF_EQUAL_TO_NOT_A_NUMBER`, a comparison with NaN
- `BC_IMPOSSIBLE_DOWNCAST_OF_TOARRAY`, a cast of `toArray()` that always fails
- `SA_FIELD_SELF_ASSIGNMENT` and `SA_LOCAL_SELF_ASSIGNMENT`, a value assigned to itself
- `IL_INFINITE_RECURSIVE_LOOP`, a method that always calls itself

Four patterns that look certain are warnings, because they also report code
that works. An image test plants such code for each:

- `RCN_REDUNDANT_NULLCHECK_WOULD_HAVE_BEEN_A_NPE`, a null check after a
  dereference. SpotBugs' own text says that the check may only be redundant.
  PMD's `MisplacedNullCheck` is an error, because it fires within one
  expression.
- `DC_DOUBLECHECK`, double-checked locking on a field that is not volatile.
  The idiom is safe for an object whose fields are all final, per section 17.5
  of the Java Language Specification. SpotBugs reports it for such an object.
- `EC_UNRELATED_TYPES` and `GC_UNRELATED_TYPES`, `equals` or a collection call
  between unrelated classes. `equals` can hold across classes, as
  `List.equals` does for two kinds of list.

## Taxonomy rows

A finding's ForePass category comes from the table above. When a row of the
taxonomy holds a pattern's defect, the finding names the row in the SARIF
property `forepass/row`. The row is always in the finding's category.

| Patterns | Row |
|---|---|
| Correctness patterns | T19-01, logic defect |
| Concurrency patterns, such as `IS2_INCONSISTENT_SYNC` | T04-01, data race |
| `DL_SYNCHRONIZATION_ON_SHARED_CONSTANT`, `USO_*`, `USBC_*` | T04-13, wrong kind of lock |
| `DE_MIGHT_IGNORE`, `DE_MIGHT_DROP` | T05-10, exception caught and discarded |
| `LI_LAZY_INIT_STATIC` | T04-09, check-then-act race |
| `RU_INVOKE_RUN`, `NO_NOTIFY_NOT_NOTIFYALL` | T04-11, concurrency protocol defect |
| `DM_NUMBER_CTOR` and the other wrapper constructors, the finalizer patterns, `UNS_UNSAFE_CALL` | T06-09, deprecated API |
| `DB_DUPLICATE_SWITCH_CLAUSES` | T06-01, repeated code |
| `RI_REDUNDANT_INTERFACES`, `US_USELESS_SUPPRESSION_*` | T06-05, excess code |
| `EI_EXPOSE_REP`, `EI_EXPOSE_REP2`, `MS_*`, `PA_*` | T06-10, internal state that other code can change |
| `CT_CONSTRUCTOR_THROW`, `MC_*`, `REFLC_*`, `REFLF_*` | T06-11, class that other code can subvert |
| `RCN_REDUNDANT_*`, `UC_USELESS_CONDITION`, `BC_VACUOUS_INSTANCEOF` | T06-12, redundant check |
| `EQ_*`, `CO_*`, `CN_IDIOM`, `SE_*` | T06-13, object method that breaks its contract |
| `REC_CATCH_EXCEPTION`, `THROWS_*`, `RR_NOT_CHECKED` | T06-14, error handling too broad or missing |
| `NM_*`, `PI_*` | T06-15, misleading name |
| `ES_COMPARING_STRINGS_WITH_EQ`, `FE_FLOATING_POINT_EQUALITY`, `ICAST_*`, and other dodgy code | T06-16, maintainability defect that no other row holds |
| Performance patterns, such as `SBSC_USE_STRINGBUFFER_CONCATENATION` | T08-14, avoidable work |
| `NORMALIZATION_AFTER_VALIDATION`, `MODIFICATION_AFTER_VALIDATION`, `IMPROPER_UNICODE` | T11-02, validator that accepts a malformed value |
| `STRUTS_FORM_VALIDATION` | T11-03, request model without validation |
| `BAD_HEXA_CONVERSION` | T11-04, lossy conversion |
| `ENTITY_LEAK`, CWE-212 | T05-08, stored entity in a response |
| `OS_OPEN_STREAM`, `ODR_OPEN_DATABASE_RESOURCE`, `OBL_UNSATISFIED_OBLIGATION` | T08-12, resource never released |
| `DLS_DEAD_LOCAL_STORE`, `UPM_UNCALLED_PRIVATE_METHOD`, `URF_UNREAD_FIELD`, `UUF_UNUSED_FIELD` | T06-04, dead code |
| `SQL_INJECTION_*`, CWE-89 | T01-01, SQL injection |
| `XSS_*`, CWE-79 | T01-02, HTML injection |
| `COMMAND_INJECTION`, CWE-78 | T01-03, command injection |
| `PATH_TRAVERSAL_IN`, `PATH_TRAVERSAL_OUT`, `SPRING_FILE_DISCLOSURE`, `WEAK_FILENAMEUTILS`, CWE-22 and CWE-552 | T01-04, path traversal |
| `URLCONNECTION_SSRF_FD`, CWE-918 | T01-05, request forgery |
| `OBJECT_DESERIALIZATION`, `JACKSON_UNSAFE_DESERIALIZATION`, CWE-502 | T01-06, unsafe deserialization |
| `HARD_CODE_PASSWORD`, `HARD_CODE_KEY`, CWE-259 and CWE-321 | T01-07, secret in source |
| `WEAK_MESSAGE_DIGEST_*`, `ECB_MODE`, `STATIC_IV`, `DES_USAGE` | T01-10, weak cryptography |
| `PREDICTABLE_RANDOM`, CWE-330 | T01-11, predictable random numbers |
| `XXE_*`, CWE-611 | T01-12, XML external entities |
| `UNVALIDATED_REDIRECT`, CWE-601 | T01-13, open redirect |
| `SPRING_CSRF_PROTECTION_DISABLED`, CWE-352 | T01-14, missing request forgery protection |
| `WEAK_TRUST_MANAGER`, `WEAK_HOSTNAME_VERIFIER`, CWE-295 | T01-15, TLS validation off |
| `ENTITY_MASS_ASSIGNMENT`, CWE-915 | T01-16, over-posting |
| `SPEL_INJECTION`, `EL_INJECTION`, `SCRIPT_ENGINE_INJECTION` | T01-17, dynamic code execution |
| `REDOS`, CWE-400 | T01-18, catastrophic backtracking |
| `INSECURE_COOKIE`, `HTTPONLY_COOKIE` | T01-19, cookie attributes |
| `TEMPLATE_INJECTION_FREEMARKER`, `TEMPLATE_INJECTION_VELOCITY`, and the others | T01-27, template injection |
| `LDAP_INJECTION`, `AWS_QUERY_INJECTION`, CWE-90 and CWE-943 | T01-28, LDAP or NoSQL query injection |
| `CRLF_INJECTION_LOGS`, CWE-117 | T01-29, log injection |
| `SAML_IGNORE_COMMENTS` | T01-30, token validation that skips a check |
| `UNSAFE_HASH_EQUALS`, CWE-203 | T01-31, compare that is not constant-time |
| `XPATH_INJECTION`, `HTTP_RESPONSE_SPLITTING`, `SMTP_HEADER_INJECTION`, `FORMAT_STRING_MANIPULATION` | T01-37, injection into another interpreter or format |
| `UNENCRYPTED_SOCKET`, `SSL_CONTEXT`, `DEFAULT_HTTP_CLIENT` | T01-38, connection without TLS or with weak TLS |
| `OVERLY_PERMISSIVE_FILE_PERMISSION`, `ANDROID_*` | T01-39, permission broader than needed |
| `SERVLET_*`, `JAXRS_ENDPOINT`, and the other endpoints | T01-40, entry point or input source |
| `LDAP_ANONYMOUS`, `TRUST_BOUNDARY_VIOLATION`, `COOKIE_USAGE` | T01-41, code security defect that no other row holds |
| `INFORMATION_EXPOSURE_THROUGH_AN_ERROR_MESSAGE`, CWE-209 | T09-04, internal detail in an error |
| `PERMISSIVE_CORS`, CWE-942 | T02-10, CORS setting that allows any origin |

The message of a security finding names its CWE. Each bug pattern has a row,
and an image test checks that, for every pattern of the image. The rows of
categories 1, 6, and 8 from T01-37, T06-10, and T08-14 on were added for
SpotBugs on 21 December 2026.

A pattern keeps the level of its SpotBugs category. A few patterns move to the
category of a PMD rule for the same defect, so the two tools agree. Examples
are `DE_MIGHT_IGNORE`, as PMD's `EmptyCatchBlock`, and `SE_BAD_FIELD`, as PMD's
`NonSerializableClass`. Security patterns can move to another warning category
whose row holds their defect, such as `USO_*` locks to T04-13.

The T01-40 markers are warnings, as other security findings are. Each one marks
a place to review, not a defect. A later release may make them notes, with a
setting that keeps them as warnings.

Ten patterns report no defect, so no row holds them. They are SpotBugs' bogus
test patterns `NOISE_*` and `TESTING*`, its placeholder `UNKNOWN`, and
`SKIPPED_CLASS_TOO_BIG`. SpotBugs reports the last one for a class too big to
analyze, and the runner's note names such classes. Some patterns come from
detectors that SpotBugs disables by default, so ForePass never reports them.
They have a row too.

## Settings

Three settings change the set. Each default is SpotBugs' own.

| Setting | Values | Default |
|---|---|---|
| `spotbugs_skip` | SpotBugs categories or bug patterns to omit | None |
| `spotbugs_threshold` | `"high"`, `"medium"`, or `"low"` | `"medium"` |
| `spotbugs_effort` | `"min"`, `"default"`, or `"max"` | `"default"` |

```toml
spotbugs_skip = ["MALICIOUS_CODE", "CT_CONSTRUCTOR_THROW"]
spotbugs_threshold = "low"
```

ForePass passes `spotbugs_skip` to SpotBugs as an exclude filter. A name in
capitals that matches no category is a bug pattern. ForePass checks each
pattern against the list of the pinned SpotBugs and Find Security Bugs. A name
that is neither a category nor a pattern fails the SpotBugs run, and the
runner's note names it. The "low"
threshold reports more findings, which SpotBugs is less sure of. The "max"
effort finds more, and takes longer.

## What SpotBugs reads

SpotBugs reads the classes of each module that the Java build compiled, with
each module's classpath, in one run. The build compiles main code only, so
SpotBugs reads no test class. SpotBugs omits a module that did not compile, and
the runner's note counts these modules.

SpotBugs names each file by its path in a source folder. ForePass finds the
file in the source folders of the built modules. A finding in a class with no
source file in the target, such as generated code, is omitted, and the
runner's note counts them. A finding in a file out of the scan scope is
omitted too.

Java lets a file sit in a folder that does not match its package. SpotBugs
names the file by its package, so ForePass then finds it by its name and its
`package` line. Some classes have no source in the target, such as a class
that a plugin generates under `target`. ForePass omits their findings, and the
runner's note counts them.

Two modules can hold a file at the same path, such as the modules of a
multi-release project. ForePass then names the file of the module whose classes
hold the file's class. When both modules compiled it, ForePass names the first
module's file, as SpotBugs' own source lookup does, and the runner's note
counts these findings.

Some findings have no line, such as a finding about a field. The finding then
names the file alone.

When SpotBugs cannot find a class that the analysis needs, it still runs. The
runner's note names up to three such classes, because checks of the code that
uses them are less exact. An error in one of SpotBugs' detectors keeps the rest
of the run, and the note names it. A report that ForePass cannot read fails
the run, so it never counts as a clean result.

The container mounts the build's work folder read only, and not the target.
ForePass writes each input file, such as the class list and the classpath.

## Comments

SpotBugs honors a `@SuppressFBWarnings` annotation. Its `justification`
element is the reason:

```java
@SuppressFBWarnings(value = "EI_EXPOSE_REP", justification = "the caller owns the list")
List<String> names() { return names; }
```

SpotBugs reads the annotation from the class file. One of SpotBugs' own
ordering rules keeps the detector that reads it enabled, so ForePass cannot
disable it. So SpotBugs honors each annotation in every inline mode. In the modes
`forepass` and `never`, the runner's note says so.

In every mode, each such annotation in a `.java` file is a finding of rule
`forepass.suppression-comment`. So the annotations stay visible, and a reason
turns the finding from a warning into a note. SpotBugs also honors the old
`edu.umd.cs.findbugs.annotations.SuppressWarnings`, and ForePass finds that one
too.

ForePass passes no filter file of the target to SpotBugs. An XML file whose
root is `<FindBugsFilter>` is a finding of rule `forepass.suppression-file`.
See [Configuration](configuration.md).

## Overlaps with PMD

PMD and SpotBugs find some of the same defects. Error Prone finds some of them
too, as [Error Prone for Java](java-errorprone.md#overlaps-with-pmd-and-spotbugs)
lists. Per decision D40, both run,
and the merged view counts an issue once when both report it at one line. An
image test plants each pair, and checks that both tools report it at the same
line.

Some pairs report exactly one defect, so a suppression or an accepted risk of
one covers the other:

| PMD rule | SpotBugs pattern |
|---|---|
| `EqualsNull` | `EC_NULL_ARG` |
| `ComparisonWithNaN` | `FE_TEST_IF_EQUAL_TO_NOT_A_NUMBER` |
| `ClassCastExceptionWithToArray` | `BC_IMPOSSIBLE_DOWNCAST_OF_TOARRAY` |
| `IdempotentOperations` | `SA_FIELD_SELF_ASSIGNMENT`, `SA_LOCAL_SELF_ASSIGNMENT` |
| `DontCallThreadRun` | `RU_INVOKE_RUN` |
| `UseNotifyAllInsteadOfNotify` | `NO_NOTIFY_NOT_NOTIFYALL` |
| `AvoidCallingFinalize` | `FI_EXPLICIT_INVOCATION` |
| `ImplicitSwitchFallThrough` | `SF_SWITCH_FALLTHROUGH` |
| `UseLocaleWithCaseConversions` | `DM_CONVERT_CASE` |
| `UnusedPrivateMethod` | `UPM_UNCALLED_PRIVATE_METHOD` |
| `DontUseFloatTypeForLoopIndices` | `FL_FLOATS_AS_LOOP_COUNTERS` |
| `SuspiciousHashcodeMethodName` | `NM_LCASE_HASHCODE` |

In the other pairs, one side also reports other defects. The merged view counts
the issue once, but a suppression of one does not cover the other:

| PMD rule | SpotBugs pattern |
|---|---|
| `BrokenNullCheck` | `NP_ALWAYS_NULL` |
| `MisplacedNullCheck` | `RCN_REDUNDANT_NULLCHECK_WOULD_HAVE_BEEN_A_NPE` |
| `JumbledIncrementer` | `IL_INFINITE_LOOP` |
| `CollectionTypeMismatch` | `GC_UNRELATED_TYPES` |
| `CloseResource` | `OS_OPEN_STREAM`, `ODR_OPEN_DATABASE_RESOURCE`, `OBL_UNSATISFIED_OBLIGATION` |
| `UnsynchronizedStaticFormatter` | `STCAL_INVOKE_ON_STATIC_DATE_FORMAT_INSTANCE` |
| `PrimitiveWrapperInstantiation` | `DM_NUMBER_CTOR` |
| `AvoidDecimalLiteralsInBigDecimalConstructor` | `DMI_BIGDECIMAL_CONSTRUCTED_FROM_DOUBLE` |
| `HardCodedCryptoKey` | `HARD_CODE_KEY` |
| `InsecureCryptoIv` | `STATIC_IV` |
| `OverrideBothEqualsAndHashcode` | `HE_EQUALS_USE_HASHCODE` |
| `NonThreadSafeSingleton` | `LI_LAZY_INIT_STATIC` |
| `SuspiciousEqualsMethodName` | `EQ_SELF_USE_OBJECT` |
| `UnusedAssignment` | `DLS_DEAD_LOCAL_STORE` |
| `AssignmentToNonFinalStatic` | `ST_WRITE_TO_STATIC_FROM_INSTANCE_METHOD` |
| `OverrideBothEqualsAndHashCodeOnComparable` | `EQ_COMPARETO_USE_OBJECT_EQUALS` |

SpotBugs' race patterns `IS2_INCONSISTENT_SYNC` and `UG_SYNC_SET_UNSYNC_GET`,
and its null patterns `NP_NULL_ON_SOME_PATH` and
`NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE`, share merge keys with Error Prone and
Infer. Each group only overlaps, so a suppression of one does not cover the
others. See [Infer for Java](java-infer.md#overlaps-with-spotbugs-and-pmd).

PMD's planted cases for each of its 57 default rules for main code ran
through SpotBugs, at the low threshold and the "max" effort. Only the pairs
above report one defect at one line. PMD's other six default rules check JUnit
tests, and SpotBugs reads no test class.

Some pairs do not merge, because the tools report different lines:

- PMD reports `DoubleCheckedLocking` at the method. SpotBugs reports
  `DC_DOUBLECHECK` at the check inside it.
- PMD reports `UnusedPrivateField` at the field. SpotBugs reports
  `UUF_UNUSED_FIELD` with no line.
- PMD reports `CloneMethodMustImplementCloneable` at the method. SpotBugs
  reports `CN_IMPLEMENTS_CLONE_BUT_NOT_CLONEABLE` at the line inside it.
- PMD reports `InsecureCryptoIv` at the array, and SpotBugs reports
  `STATIC_IV` where the code uses it. They merge only when both are on one line.
- PMD reports `NonSerializableClass` at the field. SpotBugs reports
  `SE_BAD_FIELD` with no line.

Four SpotBugs patterns of the pairs are below the default threshold:
`DM_CONVERT_CASE`, `NO_NOTIFY_NOT_NOTIFYALL`, `UPM_UNCALLED_PRIVATE_METHOD`,
and `HE_EQUALS_USE_HASHCODE`. They show with `spotbugs_threshold = "low"`.
In the planted test, SpotBugs did not report `HE_EQUALS_USE_HASHCODE` for a
class that is not public.

## Build the image

Neither tool has an official image. ForePass builds
`forepass/spotbugs:4.10.5-jdk25` from its own Dockerfile:

```bash
containers/spotbugs/build.sh
```

The image is the Eclipse Temurin 21 image, pinned by digest. It also holds
the Temurin 25 JDK, copied from the official Temurin 25 image and pinned by its
digest. SpotBugs reads the platform's classes from the JDK that it runs on. So
when a module compiles for Java 22 to 25, the run uses JDK 25 for each module.
Otherwise it uses JDK 21.

The build downloads three files and checks each one:

- SpotBugs' archive from its GitHub release. The archive has no signature. Its
  SHA-256 matches the digest that GitHub lists for the asset.
- SpotBugs' jar from Maven Central. Its PGP signature must come from the key of
  the SpotBugs maintainer Kengo Toda, `D878D4A823EAE731B729D1A8D2151178A123C97F`.
  The jar in the archive must be this jar, byte for byte.
- Find Security Bugs' jar from Maven Central. Its SHA-256 must match, and its
  PGP signature must come from the key of its author, Philippe Arteau,
  `CFC10B69382CBCF5387E51484ECE492B63E38ACF`.

The Find Security Bugs key expired in 2018. Its signature of April 2025 is
still valid in form, and gpg reports it as made by an expired key. Apache
Groovy's build trusts both keys for these groups. Without the image, SpotBugs
is skipped, and the runner's note says how to build it.

## Run it

```bash
forepass code <FOLDER>
```
