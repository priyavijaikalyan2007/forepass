<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: f7ee4c05-24f5-4d11-ac55-07e5ddc2087f
Created: 2026
-->

<!-- AGENT: User documentation for the architecture checks of Java code, with ArchUnit and jdeps, rows T07-01 to T07-03. -->

# Architecture checks for Java

ForePass checks Java code against the design that you describe in the
section `[architecture]` of `forepass.toml`. It checks three rows of
category 7:

| Row | What it finds | Rule |
|---|---|---|
| T07-01 | A layer that uses a layer above it, or one that skips a layer | `layer-violation` |
| T07-02 | A component that uses a component that the design forbids | `forbidden-dependency` |
| T07-03 | Components that depend on each other in a cycle | `component-cycle` |

Two tools read which class uses which, from the class files that the
[Java build](java-build.md) compiles. ForePass then checks both with the same
rules. Each finding is a warning.

- ArchUnit 1.5.1 runs in a self-built image, and its rules start with
  `archunit.`. It reads the line of each use.
- jdeps comes with the JDK in the image of the Java build, and its rules start
  with `jdeps.`. It reads which class uses which, with no line.

The merged view of a run counts one issue once and names each tool that
found it. The two tools differ in two ways, so a few findings come from one
tool alone:

- ArchUnit reads a use in an annotation, such as `@Marker` on a class. jdeps
  does not.
- jdeps reads a use of a constant that javac copies into the using class,
  such as `Names.NAME` for a `static final String`. javac keeps the constant's
  class in the class file, and jdeps reads that. ArchUnit does not.

## Describe the design

Name each component and the Java packages that it holds. Then say which
components are layers and which uses the design forbids:

```toml
[architecture]
layers = ["web", "service", "data"]

[[architecture.components]]
name = "web"
java = ["com.example.web.."]

[[architecture.components]]
name = "service"
java = ["com.example.service.."]

[[architecture.components]]
name = "data"
java = ["com.example.data.."]

[[architecture.components]]
name = "domain"
java = ["com.example.domain.."]

[[architecture.components]]
name = "spring-web"
java = ["org.springframework.web.."]

[[architecture.forbidden]]
from = "domain"
to = ["web", "spring-web"]
```

A pattern such as `com.example.web` names one package. Two dots at the end,
as in `com.example.web..`, take in each package below it too. A class belongs
to the component whose pattern is the most exact, so `com.example.web.admin..`
in one component wins over `com.example.web..` in another. A component can
name a library's packages, such as Spring's, so that a forbidden dependency
can keep the domain code free of it. The section
[The architecture](configuration.md#the-architecture) of the configuration page
lists each key.

## Layers

The list `layers` runs from the top layer down. By default, a layer may use
only the layer right below it. So with the layers above:

- A class in `data` that uses a class in `web` or `service` is a finding.
- A class in `web` that uses a class in `data` skips `service`, and that is a
  finding too. Any check that the service layer makes, such as whether the
  user may see a record, is then bypassed.

Some designs let a layer use any layer below it. Set `layers_skip = true` in
`[architecture]` for that. Then only a use of a higher layer is a finding.

## Cycles

Components that each reach the others form a cycle group. ForePass reports one
finding for each group. Its message lists the edges with the fewest class
pairs first, since those are the likely ones to cut. The finding sits at the
first class of the edge with the fewest class pairs.

Without components, no rule runs. The run's message then counts the package
cycles, such as "142 of them form 2 cycle groups". Package cycles are common
in Java. Each of 12 public libraries that ForePass measured has them. So
ForePass does not report them until you name the components whose cycles
matter.

## Where a finding sits

A finding names one pair of classes, the class that uses and the class that is
used. It sits at the declaration of the using class, such as
`public class Repo {`, in its source file. ArchUnit's message adds the lines of
the uses. A class with no source file in the target, such as generated code,
gives no finding, and the run's message counts it.

A cycle finding's key is the list of its components, and it sits at the edge
with the fewest class pairs. Each tool reads some uses that the other does
not. So the two can count a different number of class pairs, or put another
component in a group. Then each tool's cycle finding stands alone in the
merged view.

A component that holds no class that a tool read makes no rule fail. The run's
message names it, so a mistyped pattern does not pass unseen.

## Hide or accept a finding

Each finding of one class sits on that class's declaration. So a ForePass
comment there, such as
`// forepass:ignore archunit.layer-violation -- the cache reads the page on purpose`,
hides each finding of that rule for the class. That covers every class pair,
and any pair that the class gains later. It covers the twin rule of the other
tool too, such as `jdeps.layer-violation`.

To accept one class pair alone, add an entry for that finding to the accepted
risks file instead. See [Accepted risks](accepted-risks.md). The entry names
the finding's fingerprint, which holds the class pair.

## What the checks read

- Only the main classes that the Java build compiles. Test classes are not read.
- One class of a nested class counts as its top-level class, so `Repo$1` is
  `Repo`.
- jdeps reads the class files of each module, without `module-info.class`.
  So it needs none of the module's requirements, which a Java module would
  otherwise make it resolve first. A module that jdeps cannot read leaves its
  files unchecked, and the run's message names it.

## Runs on public code

JUnit checks its own architecture with ArchUnit tests, so its rules show what
these checks should find. ForePass built JUnit's 20 modules on 27 December
2026:

- With one component for each top-level package, such as `org.junit.jupiter`,
  neither tool found a cycle. JUnit's own test asserts the same.
- With one component for each of 72 packages, ArchUnit found 4 cycle groups.
  Each holds one of the uses that JUnit's own test allows.
- jdeps found the same groups and one more. In JUnit's Vintage engine, two
  packages import the engine's `Constants` class, whose constants javac copies.
  JUnit's own test uses ArchUnit, which cannot see such a use.

On Keycloak's services jar, a rule that `org.keycloak.utils` may not use
`org.keycloak.services.resources` gave 4 findings from each tool. The merged
view showed 4 rows, and each line that ArchUnit named matched the source.
