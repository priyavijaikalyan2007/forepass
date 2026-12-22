<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: e47a1c93-2d6f-4b58-8e0a-b3f9c5d71e26
Created: 2026
-->

<!-- AGENT: User documentation for NullAway in the Error Prone pass, when it runs, and its setting. -->

# NullAway for Java

NullAway 0.14.4 is a plugin of Error Prone. It reports code that can
dereference a null value, and a null value that reaches a place that does not
accept one. ForePass runs it in the Error Prone pass, which
[Error Prone for Java](java-errorprone.md) describes. A finding's rule is
`errorprone.NullAway`. It is a warning in row T19-01, logic defect.

## When NullAway runs

NullAway checks only code that says which values can be null. It needs one of
two settings, so ForePass chooses one from the code, in this order:

1. The setting `nullaway_annotated_packages`, when it is set. NullAway checks
   the named packages and their subpackages.
2. The target's own NullAway options `AnnotatedPackages` and `OnlyNullMarked`,
   when its build runs NullAway and its javac arguments were copied. See
   [Error Prone for Java](java-errorprone.md#how-the-pass-compiles).
3. A file that imports JSpecify's `@NullMarked` and uses it. NullAway then
   checks the code that `@NullMarked` marks, with `OnlyNullMarked`.
4. A file that imports an annotation named `Nullable`, from any package, or
   that uses one by its full name. NullAway then checks the packages of these
   files and their subpackages.

Otherwise NullAway does not run, and the runner's note says so. ForePass reads
only main code for this choice, and not the code of tests.

```toml
nullaway_annotated_packages = ["org.example.service", "org.example.api"]
```

NullAway checks `@NullMarked` code in any package, so the setting adds the
packages that it names. An empty list fails the run. The value `"NullAway"` of
`errorprone_skip` disables NullAway.

## Results on public code

| Project | How NullAway ran | NullAway findings |
|---|---|---|
| jsoup | JSpecify's `@NullMarked` | 105 |
| google-java-format | `@Nullable` imports, in 3 packages | 84 |

NullAway did not run on the seven projects of
[Error Prone for Java](java-errorprone.md#the-checks), or on Gson, because
their main code has no nullness annotation.

## Comments

NullAway honors `@SuppressWarnings("NullAway")`, and
`@SuppressWarnings("NullAway.Init")` for a field that an initializer method
sets. NullAway checks these names itself before it reports, and it has no
option that disables this. So it honors them in every inline mode, and in the
modes `forepass` and `never` the runner's note says so. Each such annotation is
still a finding of rule `forepass.suppression-comment`.

## Overlaps

NullAway, SpotBugs, and Infer find some of the same null dereferences. Per
decision D40, each tool runs, and the merged view counts an issue once when
they report it at one line. In `@NullMarked` code, the Error Prone image test
checks NullAway at the line of SpotBugs' `NP_NULL_ON_SOME_PATH` and
`NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE`. A planted Maven project showed it at
the line of Infer's `NULLPTR_DEREFERENCE` too.

NullAway reports other defects too, so a suppression of one tool's finding
does not cover the others. For the same reason, a merged row can join a nullable return that NullAway reports with a
dereference that SpotBugs reports on the same line. The row names both rules,
and the SARIF keeps each finding. See
[Infer for Java](java-infer.md#overlaps-with-spotbugs-and-pmd).
