<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 2c2a49d8-00cd-4fc9-ba27-f8c357274568
Created: 2026
-->

<!-- AGENT: User documentation for the Java services file and Keycloak provider check. -->

# Java services files and Keycloak providers

Java's `ServiceLoader` reads each `META-INF/services/<interface>` file of a
jar, and creates each class that a line names. Keycloak finds its provider
factories this way. A defect there shows only when Keycloak starts: a factory
never loads, or Keycloak fails. The ForePass services check reads the Java
sources, the services files, and each `pom.xml` inside ForePass. When the
[Java build](java-build.md) compiled your code, it reads the class files too.
The check itself runs no tool and no container.

| Rule | What it finds | Level | Category |
|---|---|---|---|
| `java-services.unloadable-provider` | A services line that `ServiceLoader` cannot load | Error | 19, row T19-03 |
| `java-services.missing-provider-class` | A services line that names no class of the target, where the target shows the class should be its own | Warning | 19, row T19-03 |
| `java-services.unregistered-keycloak-factory` | A Keycloak provider factory that no services file names | Warning | 19, row T19-03 |
| `java-services.duplicate-keycloak-id` | Two factories of one SPI in one module whose `getId()` returns the same id | Warning | 19, row T19-03 |
| `java-services.keycloak-not-provided` | A dependency on an artifact that the Keycloak server ships, outside the `provided` scope | Warning when the build bundles dependencies, else a note | 2, row T02-18 |
| `java-services.provider-not-subtype` | A services line whose class neither implements nor extends the service, as the class files show | Error | 19, row T19-03 |

## Which files

The check reads each `.java` file and each `pom.xml`. It reads the services
files of Keycloak interfaces, whose names start with `org.keycloak.`, in the
main resources. Keycloak reads them with Java's `ServiceLoader`. Another
framework may read its own services files with its own rules, so the check
leaves them alone.

A file under `src/test`, a folder whose name starts with `src/test`, `src/it`,
or a folder whose name starts with `src/integration` belongs to the tests. The
jar does not hold it. The check omits the folders that ForePass always omits,
such as `target`, and the paths of the
[scan scope](configuration.md#the-scan-scope).

The check runs when a Java file or a `pom.xml` names `org.keycloak`, or when the
target has a services file of a Keycloak interface.

## Lines that do not load

Java reads one binary class name on each line, drops what follows `#`, and
drops the spaces and tabs around the name. A nested class is written
`com.example.Outer$Inner`. `ServiceLoader` fails with
`ServiceConfigurationError` when a line:

- is not a class name
- names no class
- names an interface or an abstract class
- names a class that is not public, or an inner class that is not `static`
- names a class without a public constructor that takes no parameters

Keycloak 26.8.3 does not catch that error where it loads providers, in
`DefaultProviderLoader`, `ProviderManager`, and `KeycloakProcessor`.

`java-services.unloadable-provider` is an error, because the check reads the
class or the line itself. A class of a test source counts too, because the jar
does not hold it.

A line can name a class that the check cannot read: a class of a dependency
jar, or a class that a build step generates. So a missing class is a warning,
`java-services.missing-provider-class`. The check reports it only when the
target shows that the class should be its own:

- the target declares the class's package in a Java source, or
- the target holds a class of the same name in a package that shares the first
  two parts of the line's package, such as `com.example`

A package that holds Kotlin, Groovy, or Scala sources is not checked, because
the check reads only Java. The runner's note in `summary.md` counts the lines
it could not check.

## Class files of the build

The check can read class files when the [Java build](java-build.md) compiled
the module that holds a services file. It reads the class files of that
module and of its compile classpath. The compile classpath includes `provided`
dependencies, such as Keycloak's own jars, but not `runtime` dependencies.
The check reads only the header of each class file: its name, its
superclass, its interfaces, and its access flags. It runs no class.

The module is the nearest one whose folder holds the services file. When that
module did not compile, the check does not read its lines against another
module's classes.

- A line whose class neither implements nor extends the service, through its
  superclasses and interfaces, is `java-services.provider-not-subtype`. Java's
  `ServiceLoader` fails with `ServiceConfigurationError: Provider ... not a
  subtype`.
- The check now reads a line that names a class of a dependency jar. A class
  in neither the module's classes nor its classpath is
  `java-services.missing-provider-class`. This finding stays a warning for
  two reasons. The server can supply a class at run time that the module
  does not depend on. A `runtime` dependency is not on the compile classpath.
- A dependency class that is an interface, an abstract class, or not public is
  `java-services.unloadable-provider`.
- The build can hold a class that the sources do not declare, such as a class
  that a build step generates. The check reads such a class from its class
  file, and the class check replaces the warning of the source check.

The check reports a class as missing only when it could read everything:

- the build wrote the module's classpath, which a classpath file of your own
  build may not do
- each class folder and jar of the classpath is there and reads, and none is a
  link outside the build's work folder
- the class's package holds no Kotlin, Groovy, or Scala source, whose classes
  your build may write to another folder

A class of the Java platform cannot implement a Keycloak interface, so the
walk does not need the platform's own classes. When a supertype is in no jar
of the classpath, the check cannot tell, and does not report the line. The
runner's note counts the lines that it checked against the class files, and
the lines that it could not check that way.

Without a build, the check reads no class file, and its note says so. The
`java-build` row of the summary names the settings that start the build.

## Factories with no services line

A Keycloak provider factory loads only when a services file names it. The
check finds each public class that is not abstract and that implements a
Keycloak factory interface. It follows the class's supertypes through the
target's own classes. It knows:

- 161 factory interfaces of Keycloak 26.8.3. They are the class that each of
  its 160 SPIs names in `getProviderFactoryClass()`, and the names of its own
  services files. Examples are `AuthenticatorFactory`, `ProtocolMapper`, and
  `GroupStorageProviderFactory`.
- six abstract classes of Keycloak that extensions often extend, such as
  `AbstractOIDCProtocolMapper`
- each interface of the target that extends `ProviderFactory`, for an SPI
  that the target defines

These classes are not reported, because they are not meant for a services
file:

- a class that reaches Keycloak only through a class outside the target. The
  check cannot see that class's supertypes.
- a class without a public constructor that takes no parameters, which
  `ServiceLoader` cannot create
- a class that the main sources create with `new`
- a class that another class of the main sources extends, which is a base

A test that creates a factory with `new` does not hide it.

`@AutoService(Interface.class)` writes the services file at build time, so the
check counts it as a registration.

## Two factories with one id

Keycloak keys each factory by its SPI and its id. When two factories of one
SPI return the same id from `getId()`, Keycloak keeps one of them and logs the
other only at debug level. The same id under two SPIs is not a clash.

The check compares the factories of one module, because a module builds one
jar, whose factories always load together. Two modules may never be deployed
together.

Keycloak's guide replaces a provider with a factory of the same id and a
higher `order()`. Keycloak then keeps the higher order. So a pair where either
factory declares `order()` is not reported.

The check reads the id when `getId()` returns a string literal or a
`static final String` constant. Otherwise it does not compare the factory.

## Keycloak dependencies

Keycloak supplies its own classes to each provider. Its guide puts Keycloak
dependencies in the `provided` scope. It also says that Keycloak loads
provider jars without isolation, so a jar must not hold classes that conflict
with Keycloak's own. A build that bundles dependencies, such as with the shade
plugin, copies each `compile` and `runtime` dependency into the jar.

The check reads each `pom.xml` of a provider module, which is a module that
registers a Keycloak provider. It reads the dependencies that the module
inherits from a parent `pom.xml` in the target too. Such a finding lands in the
parent, once.

The check reports only the 35 `org.keycloak` artifacts that the Keycloak
26.8.3 server ships. They are the dependencies of `keycloak-quarkus-server`,
followed through Keycloak's own module poms. Examples are `keycloak-core`,
`keycloak-server-spi`, and `keycloak-services`. The admin client and the
test framework are not among them, so a provider may bundle them.

| Scope | Result |
|---|---|
| `provided`, `test`, or `import` | Not reported |
| `compile` or `runtime` | Reported |
| None, with a scope in `dependencyManagement` of the pom or of a parent pom in the target | That scope decides |
| None, and no `dependencyManagement` sets one | Reported, because Maven's default is `compile` |
| A `${property}`, or a parent pom outside the target | Not reported, because the check cannot tell |

Keycloak's BOMs, `keycloak-spi-bom` and `keycloak-parent`, set no scope at
26.8.3. So a dependency with no scope under either BOM is in the `compile`
scope.

A `compile` dependency harms the provider only when the build puts it into the
provider jar, or next to it. So the finding is a warning when the build uses
one of these plugins. The check reads the pom, its parent poms in the target,
and their profiles.

- `maven-shade-plugin` or `maven-assembly-plugin`, which build one jar with
  the dependencies
- `maven-dependency-plugin` with the goal `copy-dependencies` or
  `unpack-dependencies`, which can put them in Keycloak's `providers` folder

Otherwise it is a note, because the build does not bundle today. A plugin in
`<pluginManagement>` alone runs no goal, so it does not count. When a
parent pom lies outside the target, the check cannot see its plugins, so the
finding is a warning.

A module of Keycloak's own source builds Keycloak itself, so the check does
not read it. The check knows one by its parent chain: it reaches
`org.keycloak:keycloak-parent` or `org.keycloak.bom:keycloak-bom-parent` as a
pom of the target. A group under `org.keycloak`, such as
`org.keycloak.quickstarts`, is not enough.

The check refuses a `pom.xml` with a `DOCTYPE`. A Maven `pom.xml` has none,
and a `DOCTYPE` is where XML declares entities.

## Comments

A services file takes `#` comments. Put a
[ForePass comment](configuration.md#the-forepass-comment) on the line above:

```text
# forepass:ignore java-services.missing-provider-class -- a build step generates this class
com.example.generated.AcmeFactory
```

XML does not allow `--` inside a comment, so in a `pom.xml` the words after the
rule are the reason:

```xml
<!-- forepass:ignore java-services.keycloak-not-provided the module shades this on purpose -->
<scope>compile</scope>
```

## Results on Keycloak's own source

The check read the source of Keycloak 26.8.3: 981 services lines, 8,604 Java
files, and 189 `pom.xml` files, in about 9 seconds. It reported 4 findings:

- one services line that names a class that is not in the source. No SPI loads
  that interface, so Keycloak never reads the line.
- two factories that nothing registers or creates
- one factory that Keycloak's own build step registers in code, with its class
  literal. The check does not see that, so this one is a false positive.

## What it does not check

- Whether a class implements the interface that its services file names,
  when the [Java build](java-build.md) did not compile its module.
- A line that names a class of a dependency jar, when the Java build did not
  compile its module.
- Whether a class from a jar has a public constructor with no parameters.
- Whether a nested class from a jar is `static`. A class file's own access
  flags do not say so, and the check reads only the header.
- A factory that the target registers in code by its class literal.
- The scope of a dependency in a Maven profile.
- A Gradle build file.

## Run it

```bash
forepass code <FOLDER>
```
