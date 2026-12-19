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
sources, the services files, and each `pom.xml` inside ForePass. It compiles
nothing, and it runs no tool and no container.

| Rule | What it finds | Level | Category |
|---|---|---|---|
| `java-services.unloadable-provider` | A services line that `ServiceLoader` cannot load | Error | 19, row T19-03 |
| `java-services.unregistered-keycloak-factory` | A Keycloak provider factory that no services file names | Warning | 19, row T19-03 |
| `java-services.duplicate-keycloak-id` | Two factories of one SPI whose `getId()` returns the same id | Warning | 19, row T19-03 |
| `java-services.keycloak-not-provided` | A Keycloak dependency of a provider module outside the `provided` scope | Warning | 2, row T02-18 |

## Which files

The check reads each `.java` file and each `pom.xml`. It reads the services
files of the main resources, such as
`src/main/resources/META-INF/services/org.keycloak.authentication.AuthenticatorFactory`.
A file under `src/test/` or `src/it/` belongs to the tests, which the jar does
not hold. The check leaves out the folders it always leaves out, such as
`target`, and the paths of the [scan scope](configuration.md#the-scan-scope).

The check runs when the target has a services file, or when a Java file or a
`pom.xml` names `org.keycloak`.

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

A class of a test source is reported too, because the jar does not hold it.

A line can name a class of a dependency jar. Without the build's classpath the
check cannot see that class. So it reports a missing class only when the
target shows that the class should be its own. Either the target declares its
package, or it holds a class of the same name in another package. The runner's
note in `summary.md` counts the lines it could not check.

## Factories with no services line

A Keycloak provider factory loads only when a services file names it. The
check finds each public class that is not abstract and that implements a
Keycloak factory interface. It follows the class's supertypes through the
target's own classes. It knows:

- the 152 factory interfaces that Keycloak 26.8.3 registers in its own
  services files, such as `AuthenticatorFactory` and `ProtocolMapper`
- six abstract classes of Keycloak that extensions often extend, such as
  `AbstractOIDCProtocolMapper`
- each interface of the target that extends `ProviderFactory`, for an SPI
  that the target defines

A class that reaches Keycloak only through another class outside the target
is not reported, because the check cannot see that class's supertypes.

`@AutoService(Interface.class)` writes the services file at build time, so the
check counts it as a registration.

## Two factories with one id

Keycloak keys each factory by its SPI and its id. When two factories of one
SPI return the same id from `getId()`, Keycloak keeps one of them and logs the
other only at debug level. The same id under two SPIs is not a clash.

The check reads the id when `getId()` returns a string literal or a
`static final String` constant. Otherwise it does not compare the factory.
It does not compare against Keycloak's built-in ids, because Keycloak's guide
shows how to replace a built-in provider on purpose.

## Keycloak dependencies

Keycloak supplies its own classes to each provider. Its guide puts Keycloak
dependencies in the `provided` scope. It also says that Keycloak loads
provider jars without isolation, so a jar must not hold classes that conflict
with Keycloak's own. A build that bundles dependencies, such as with the shade
plugin, copies each `compile` and `runtime` dependency into the jar.

The check reads each `pom.xml` of a provider module, which is a module that
registers a Keycloak provider. A dependency whose groupId is `org.keycloak`, or
starts with `org.keycloak.`, is reported in these cases:

| Scope | Result |
|---|---|
| `provided`, `test`, or `import` | Not reported |
| `compile` or `runtime` | Reported |
| None, with a scope in `dependencyManagement` of the pom or of a parent pom in the target | That scope decides |
| None, and no `dependencyManagement` sets one | Reported, because Maven's default is `compile` |
| A `${property}`, or a parent pom outside the target | Not reported, because the check cannot tell |

Keycloak's BOMs, `keycloak-spi-bom` and `keycloak-parent`, set no scope at
26.8.3. So a dependency with no scope under either BOM is in the `compile`
scope. A module that uses Keycloak without registering a provider, such as an
application that uses the admin client, is not checked.

The check refuses a `pom.xml` with a `DOCTYPE`. A Maven `pom.xml` has none,
and a `DOCTYPE` is where XML declares entities.

## Comments

A services file takes `#` comments. Put a
[ForePass comment](configuration.md#the-forepass-comment) on the line above:

```text
# forepass:ignore java-services.unloadable-provider -- loaded from the plugin jar
com.example.plugin.RemoteFactory
```

XML does not allow `--` inside a comment, so a ForePass comment with a reason
cannot go in a `pom.xml`. To accept a finding there, add it to the
[accepted-risk register](accepted-risks.md).

## What it does not check

- A class that does not implement the interface that its services file names.
  That needs the class files of the build.
- A line that names a class of a dependency jar. That needs the build's
  classpath.
- The scope of a dependency in a Maven profile.
- A Gradle build file.

## Run it

```bash
forepass code <FOLDER>
```
