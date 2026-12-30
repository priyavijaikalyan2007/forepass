<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: d4e4e3f1-17b1-4cd9-ab6d-c810cd3b488b
Created: 2026
-->

<!-- AGENT: User documentation for the Infer runner, its capture of the Java build, its settings, and its image. -->

# Infer for Java

Infer 1.3.0 is a static analyzer from Meta. It follows the paths of a Java
program across methods, and reports data races, deadlocks, null dereferences,
and resource leaks. ForePass runs it over each module that the Java build
compiled, so it runs only after the Java build stage. See
[Java build](java-build.md).

Infer runs by default. The setting `infer = false` skips it:

```toml
infer = false
```

When Infer is skipped, the report's list of what the run did not test names it.
The setting is your choice, so the skip does not give exit status 4.

A finding's rule is `infer.<issue type>`, such as
`infer.THREAD_SAFETY_VIOLATION`. The issue type is Infer's own name, which
Infer's page "List of all issue types" describes.

## The checks

Infer runs its default checkers for Java: Pulse, RacerD, Starvation, and two
small checkers for map loops and Android fragments. Together they can report
56 issue types. Six of them follow:

| Issue type | Checker | What it reports | Taxonomy row | Level |
|---|---|---|---|---|
| `THREAD_SAFETY_VIOLATION` | RacerD | A field that one thread writes while another reads or writes it, with no lock | T04-01 | Warning |
| `STARVATION` | Starvation | A blocking call, such as a wait for a lock, on the UI thread | T04-11 | Warning |
| `DEADLOCK` | Starvation | Two threads that take the same locks in opposite orders | T04-11 | Warning |
| `NULLPTR_DEREFERENCE` | Pulse | A value that can be null on some path, and that the code then uses | T19-01 | Warning |
| `PULSE_RESOURCE_LEAK` | Pulse | A stream, reader, or other closeable that the code opens and never closes | T08-12 | Note |
| `INEFFICIENT_KEYSET_ITERATOR` | inefficient-keyset-iterator | A loop over `keySet()` that looks up each value | T08-14 | Note |

Each issue type takes the level of its ForePass category, as the other Java
tools do. Categories 6 and 8 hold maintainability and performance findings,
which are notes. So a leak and a slow loop, in category 8, are notes, and the
other issue types are warnings. See
[Levels of maintainability and performance findings](configuration.md#levels-of-maintainability-and-performance-findings).

The file `src/tool/forepass/data/infer-issue-types.txt` lists the 144 issue
types of Infer's Java checkers. For each, it gives the checker, whether Infer
enables it by default, and its taxonomy row. An image test checks this list
against the pinned image.

## Results on public code

On ten public Java projects, Infer took the times below on an arm64 host, which
runs the amd64 image under emulation. The time covers the capture and the
analysis, after the Java build. Infer reads main code only.

| Project | Modules | Time | Warnings | Notes |
|---|---|---|---|---|
| Apache Commons Lang | 1 | 25 s | 4 | 1 |
| Gson | 5 | 25 s | 32 | 1 |
| google-java-format | 1 | 27 s | 3 | 3 |
| jsoup | 1 | 33 s | 50 | 8 |
| Maven Resolver | 24 | 125 s | 10 | 1 |
| Maven Surefire | 3 | 15 s | 1 | 0 |
| Spring PetClinic | 1 | 6 s | 1 | 0 |
| keycloak-orgs | 1 | 17 s | 2 | 0 |
| Keycloak quickstarts | 14 | 62 s | 0 | 0 |
| keycloak-restrict-client-auth | 1 | 7 s | 0 | 0 |

The 117 findings are 67 data races, 36 null dereferences, and 14 leaks. Of the
races, 50 are in jsoup, in classes such as `Element` that take a lock. RacerD
treats code that takes a lock as code that can run on any thread, which its
messages call a background thread. It then reports each access to the same
field that holds no lock.

A check by hand of six null and leak findings found four false positives. In
the other two, the code does not rule out the defect:

- Two values from `Map.get` that the code uses with no check.
- Two values that a check in a library makes safe: Spring's `Assert.notNull`
  and Guava's `Strings.isNullOrEmpty`. Infer does not read these checks.
- A lookup in an `EnumMap` that holds a value for each of the enum's two
  constants.
- A writer over a stream that the caller owns, and so must not close.

In a full run of the code track on jsoup, 4 of the 8 leaks merged with PMD's
`CloseResource`. No race merged, because SpotBugs reports none in jsoup.

## How the run works

The run has two steps, both in one container.

1. **Capture.** For each built module, Infer runs javac with the module's
   javac call, and records the code. A call whose release, source, or target
   is 22 to 25 runs JDK 25's javac, and any other call JDK 21's. When the Java build recorded the
   module's call, the runner reuses it, with its annotation processors. Otherwise
   it builds a call from the module's classpath and sources, as the Error Prone
   pass does. See [Error Prone for Java](java-errorprone.md#how-the-pass-compiles).
2. **Analysis.** Infer analyzes all the captured modules at once, so it follows
   calls from one module into another.

The capture writes classes and generated sources to the run's own folders, and
never to the build's copy of the target. A module that does not capture is
named in the runner's note. When no module captures, the run fails.

Infer reports each issue at a line of the code that the target wrote. A finding
in generated code is omitted, and the runner's note counts it.

Infer reports a leak at a last access to the resource, once for each access.
ForePass reports it at the line that opens the resource, as PMD and SpotBugs
do, so one resource gives one finding. When a call opens the resource in
another file, the finding is at that call.

## Settings

| Setting | Values | Default |
|---|---|---|
| `infer` | `true` or `false` | `true` |
| `infer_skip` | Infer issue types to omit | None |

```toml
infer_skip = ["NULLPTR_DEREFERENCE"]
```

ForePass checks each name of `infer_skip` against the issue type list. A name
that is not an Infer issue type fails the Infer run, and the runner's note
names it. See [Configuration](configuration.md).

## The target's .inferconfig

Infer reads its options from a `.inferconfig` file. ForePass always gives
Infer its own file, so Infer never reads the target's file itself. Instead the
runner reads the target's root `.inferconfig`, and honors the options that add
checks:

- Each key that enables a checker, such as `"starvation": true`.
- Each issue type that `enable-issue-type` names.
- The taint options `pulse-taint-sources`, `pulse-taint-sinks`,
  `pulse-taint-propagators`, and `pulse-taint-policies`, each as a list of JSON
  records.

It drops every other option, such as a checker set to `false`, a list of issue
types or paths to ignore, or a taint sanitizer. It also drops
`pulse-taint-config`, which names other files. The runner's note names each
option that it honors and each one that it drops.

Infer's taint check has no sources or sinks of its own. So it reports
`TAINT_ERROR`, in row T01-41, only for a target whose `.inferconfig` names
them:

```json
{
  "pulse-taint-sources": [{"class_names": ["com.example.Request"], "method_names": ["param"]}],
  "pulse-taint-sinks": [{"class_names": ["java.lang.Runtime"], "method_names": ["exec"]}]
}
```

## Comments

Infer honors two comments in Java code. Each names the issue types that it
hides:

```java
// @infer-ignore NULLPTR_DEREFERENCE
return value.trim();
```

- `@infer-ignore` hides the issue types on its own line and the next line.
- `@infer-ignore-every` hides them in the whole file.

Infer keeps an issue that a comment hides in its report, and marks it. In the
inline mode `always`, ForePass drops such an issue, and the runner's note
counts it. In the modes `forepass` and `never`, ForePass reports it.

Infer also honors two kinds of annotation on a method, a field, or a class:

- An annotation whose name ends in `SuppressLint`, such as Android's, with an
  issue type or its readable name. Examples are
  `@SuppressLint("THREAD_SAFETY_VIOLATION")` and
  `@SuppressLint("Thread Safety Violation")`.
- An annotation whose name ends in the issue type without its first word. For
  example, `@IgnoreNullDereference` hides `NULLPTR_DEREFERENCE`.

Infer drops such an issue before its report, and no option of Infer stops
this. So in the strict modes, the runner's note says that Infer honored these
annotations.

In every mode, each `@infer-ignore` comment and each `@SuppressLint` annotation
with an Infer issue type is a finding of rule `forepass.suppression-comment`. A
comment after the annotation can give a reason, which turns the finding from a
warning into a note. The check does not count an annotation of the second
kind. Ordinary names, such as `@MapKey` or `@ResponseError`, end in such words
too, so the count would hold annotations that hide nothing.

## Overlaps with SpotBugs and PMD

Infer, SpotBugs, PMD, and Error Prone find some of the same defects. Per
decision D40, all of them run, and the merged view counts an issue once when
they report it at one line. An image test plants each defect, and checks that
Infer reports it at the line of SpotBugs. The Error Prone image test plants
the cases of `GuardedBy` and NullAway, and checks them at the line of SpotBugs.

| Infer issue type | SpotBugs patterns | PMD rule | Error Prone check |
|---|---|---|---|
| `THREAD_SAFETY_VIOLATION` | `IS2_INCONSISTENT_SYNC`, `UG_SYNC_SET_UNSYNC_GET` | None | `GuardedBy` |
| `NULLPTR_DEREFERENCE` | `NP_NULL_ON_SOME_PATH`, `NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE` | None | `NullAway` |
| `PULSE_RESOURCE_LEAK` | `OS_OPEN_STREAM`, `ODR_OPEN_DATABASE_RESOURCE`, `OBL_UNSATISFIED_OBLIGATION` | `CloseResource` | None |

Each tool also reports other defects under its rule. So the merged view counts
the issue once, but a suppression of one does not cover the others.

## The image

ForePass builds the image `forepass/infer:1.3.0-jdk25` from `containers/infer/`,
on the same Temurin JDK 21 image as its other Java tools. The image also holds
the Temurin 25 JDK, copied from the official Temurin 25 image and pinned by its
digest. The build downloads
Infer's release archive for Linux x86_64 from Infer's GitHub releases, and
checks it by SHA-256. A first build stage unpacks the archive with Ubuntu's
`xz-utils`, and the image keeps only Infer's folder. `containers/infer/apt.txt`
pins `xz-utils` by exact version, and the build fails when apt changes any
other package.

Infer publishes no Linux build for arm64. So ForePass builds and runs this
image for linux/amd64, and an arm64 host, such as a Mac with Apple silicon,
runs it under emulation. A host with no amd64 emulation skips Infer, and the
runner's note says how to enable it.

```sh
containers/infer/build.sh
```

The container runs as an unprivileged user, with no network. It mounts the
build's work folder read only, and not the target.
