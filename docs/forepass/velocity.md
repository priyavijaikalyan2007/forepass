<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 1880a922-c859-4684-b8a9-53c131bced93
Created: 2026
-->

<!-- AGENT: User documentation for the Velocity template check and its settings. -->

# Velocity templates

ForePass reads each Velocity template, `.vm` or `.vtl`, as text. It runs no
template and no Java. It follows the grammar of Velocity 2.5.

| Rule | What it finds | Level | Category |
|---|---|---|---|
| `velocity-template.undefined-macro` | A call of a macro that no template of the target defines | Warning | 19, row T19-01 |
| `velocity-template.evaluate-value` | `#evaluate`, `$render.eval`, or `$render.recurse` on a value | Warning | 1, row T01-27 |
| `velocity-template.reflection` | A member of `$class`, or a reference that reaches Java reflection | Warning | 1, row T01-27 |
| `velocity-template.unescaped-reference` | A value written into an HTML template without escaping. Off by default | Warning | 1, row T01-02 |

The check skips what Velocity does not run:

- comments, `## ...` to the end of the line, `#* ... *#`, and `#** ... *#`
- unparsed blocks, `#[[ ... ]]#`
- an escaped directive or reference, such as `\#footer()` or `\$name`

Inside the arguments of a directive, a string keeps its text. So
`#set($a = "##")` holds a string, not a comment, as in Velocity.

## A macro that no template defines

Velocity writes a call of an unknown macro to the page as plain text. With
strict mode on, the page fails instead. The check reports these calls:

- `#name(...)` and `#{name}(...)`, with the `(` straight after the name
- `#@name`, a block macro call

A name without parentheses is not a call. So the color `#E0E0E0` and the link
`#top` are not reported. Velocity's strict mode treats them the same way.

A macro is known when one of these defines it:

- a `#macro(name ...)` in any Velocity template of the target
- a directive of Velocity 2.5, such as `#foreach` or `#evaluate`
- a custom directive in the target's Java code. That is a class in a file
  that imports `org.apache.velocity.runtime.directive`, whose `getName()`
  returns the name as a string.
- the setting `velocity_macros`
- `#return`, in what looks like an AWS AppSync template. That is a `.vtl`
  file, or a file that uses `$util`, `$ctx`, or `$context`. Plain Velocity has
  no `#return`, so this guess can only hide a misspelled call.

The runner's note in `summary.md` lists the custom directives that it found.

The setting `velocity_macros` names the macros and directives that come from
outside the target, such as a library in a jar or a custom directive:

```toml
velocity_macros = ["springMessage", "springUrl"]
```

## `#evaluate` on a value

`#evaluate` runs its argument as a Velocity template. When the argument holds
user input, the user writes template code, which can call Java methods.

The Velocity Tools `RenderTool`, `$render` by default, does the same with
`$render.eval(...)` and `$render.recurse(...)`. The check reads the last
argument of these.

| Expression | Result |
|---|---|
| `#evaluate('Hello')` | Not reported |
| `#evaluate("Hello")` | Not reported |
| `#evaluate("Hello $name")` | Reported. A double-quoted string inserts `$name` first |
| `#evaluate($template)` | Reported |
| `$render.eval($params.demo)` | Reported |

## Reflection

Velocity's default introspector, `UberspectImpl`, lets a template call any
public method. That includes `getClass()`, so a template can reach a Class
object. From there it can load any class, such as `java.lang.Runtime`, and run
a command. Only `SecureUberspector` blocks this, with the classes and packages
that `introspector.restrict.classes` and `introspector.restrict.packages` list.

The check reports:

- a member of `$class`, such as `$class.inspect(...)`. `$class` is the
  Velocity Tools `ClassTool` by default, or a value with that name that the
  application passes. A bare `$class` only writes text, so it is not
  reported. Nor is a `$class` that the template binds itself, with `#set`,
  `#foreach`, `#define`, or a macro parameter, such as a CSS class name.
- a reference with `.class`, `.classLoader`, `.getClass()`,
  `.forName(...)`, `.getClassLoader()`, or `.loadClass(...)`
- a reference that reads methods, fields, or constructors, such as
  `.getMethod(...)`, `.getDeclaredField(...)`, or `.declaredMethods`, or calls
  `.setAccessible(...)`

Velocity reads a property with its getter in either case of the first letter.
So `.Class` and `.ClassLoader` count too. A method counts only when the
template calls it, with parentheses. A name that only starts the same way,
such as `$user.className`, is not reported.

To fix a reflection finding, set `introspector.uberspect.class` to
`org.apache.velocity.util.introspection.SecureUberspector`. Pass the template
only the values it needs.

The `ClassTool` needs another fix. It loads any class by name, lists its
methods and fields, and its `type` gives the Class object. `SecureUberspector`
blocks calls on that Class object, but not the tool's own methods. So take the
`ClassTool` out of the toolbox unless a page needs it.

## Unescaped references in HTML

Velocity writes each value as it is. It does not escape HTML by default. So in
an HTML template, a value that holds user input becomes markup on the page,
which is cross-site scripting.

This rule would report nearly every line of most templates. So it is off until
the setting `velocity_html_templates` names your HTML templates, with globs
relative to the target root:

```toml
velocity_html_templates = ["src/main/resources/templates/**/*.vm"]
```

In a glob, `*` matches within one folder and `**` matches any number of
folders. Omit templates that write text, JSON, or email text.

The rule reports a reference that the template writes. It does not report:

- a reference inside the arguments of a directive, such as `#if($user.admin)`,
  or of a method, such as `$link.setPath($path)`
- one call of an escaping method, such as `$esc.html($name)`
- a fixed character of the Velocity Tools `EscapeTool`, such as `$esc.d` for
  `$` or `$esc.h` for `#`
- the loop scope that Velocity sets, such as `$foreach.count`, and the body of
  a block macro, `$bodyContent`
- a name that each `#set` of the template gives an escaped value or a fixed
  literal, such as `#set($safe = $esc.html($raw))`

The escaping methods are `$esc.html(...)` and `$esc.xml(...)` by default. The
setting `velocity_escapers` adds your own, each as a context name and a method:

```toml
velocity_escapers = ["html.escape"]
```

An application can also escape each value for the whole engine, with
Velocity's `EscapeHtmlReference` event handler. In that case, leave the rule
off. The rule can be on while a file of the target names `EscapeHtmlReference`. The file can be Java, Kotlin, Groovy, properties, XML, or YAML. The runner's note then names that file.

The lists of the global and per-target files join for all three settings.

## Comments

A Velocity comment holds a [ForePass comment](configuration.md#the-forepass-comment).
Put it on the line above the finding:

```velocity
## forepass:ignore velocity-template.undefined-macro -- a jar defines the footer macro
#footer()
```

## What it does not check

- A template that does not parse. That needs Velocity and Java, and it comes
  with the Java build stage (#447).
- A macro call with a space before its `(`, or a macro call without
  parentheses
- A value that a template escapes with a method of its own data model. Name
  the method in `velocity_escapers`.
- A template whose name ends in another extension, such as `.html`
- Java code that builds a template from input. That is a Java check, planned
  with Find Security Bugs (#448).

## Run it

```bash
forepass code <FOLDER>
```
