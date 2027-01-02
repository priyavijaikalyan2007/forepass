<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: d2079827-8ee0-4d81-9f53-fd20094308e0
Created: 2026
-->

<!-- AGENT: User documentation for the .NET C# code-security runner. -->

# Static analysis with the .NET analyzers

The .NET runner covers the C# code-security rows, beside Opengrep. It runs three
analyzer sets inside the target build and reads the diagnostics the compiler
writes. The sets are Security Code Scan, the built-in .NET security rules, and
Roslynator. It runs from a self-built image.

## Why this runner is different

The other runners read files from the outside. The .NET analyzers do not. They
run inside the target's own build, so the runner has to build the target and
read what the compiler reports. Three things follow from that.

- A build writes to the tree, so the runner copies the target to a scratch and
  builds the copy. The target itself stays read-only and unchanged. The runner
  deletes the scratch when it finishes.
- A restore needs the network to fetch the target's packages. This is a per-tool
  permission, and the default is to skip. See below.
- The analyzers run inside the build, so a target's build settings can hide
  findings. See [Settings that hide findings](#settings-that-hide-findings).

## Build the image first

```bash
./containers/dotnet/build.sh
```

The Dockerfile pins the .NET SDK base image by digest, and
`containers/dotnet/analyzers.props` pins each analyzer by an exact version. The image build compiles a stub project through the same injection path that a scan uses. So the image build fails if an analyzer cannot load on the pinned SDK. See `containers/README.md`.
If the image is not built, the runner skips with a hint, and the run continues.

## Grant the restore

The runner builds your project, which runs your project's own MSBuild code. It
also restores packages, which needs the network. So it is off by default.
Grant it in the per-target `forepass.toml`.

```toml
[network]
dotnet = "restore"
```

With the permission, the runner restores with the network once, then builds
offline with the network off. Without it, the runner skips and the report
records why. The run then exits with status 4, since the check waits for the
grant. To keep the runner off and exit 0, set `dotnet = "none"`. See [Checks that wait for a setting](configuration.md#checks-that-wait-for-a-setting). A target with no .NET project or solution file is also skipped.

### Build with the network off

You can consent to the build but keep the network off.

```toml
[network]
dotnet = "offline"
```

With this grant, the restore runs with the network off too. The image already
holds Security Code Scan and Roslynator, the two packages that ForePass adds.
So a project with no packages of its own restores and builds.

A project that needs a package from the network fails its restore, with the
NuGet code `NU1301`. The report names that project as not checked. The run
message says that it needs packages from the network, and it names the grant
`restore`. When each project needs the network, the runner skips, and the run
exits with status 4, as it does with no grant.

## What it reports

Each rule of each analyzer in the image runs, as a compiler runs with its
warnings on. The analyzers' authors built each rule for a reason, so a rule
stays off only for a reason that ForePass records. A finding's rule is the
native identifier, so it matches the vendor documentation.

- The built-in .NET rules, with the `CA` prefix, such as `CA3001` for SQL
  injection.
- The rules of the SDK's source generators, with the `SYSLIB` prefix.
- Security Code Scan, whose rules carry the `SCS` prefix.
- Roslynator, whose rules carry the `RCS` prefix.
- Each C# compiler warning, with the `CS` prefix. The image runs each warning
  wave, unless your project or its `Directory.Build.props` sets
  `WarningLevel`. A lower level gets a note, since it hides some warnings.

Each rule runs at the default severity that its authors gave it. A Warning
rule is a warning, and an Info rule is a note. Some rules are Hidden, an
editor's hint that a build never shows, such as Roslynator's `RCS1005`. The
image runs each one as a note. The setting `hidden_rules = "drop"` drops them.

`src/tool/forepass/data/dotnet-rules.tsv` lists each rule of the image, with
its category, its default severity, and whether it runs.

### Categories

The SDK gives each rule a category, and ForePass maps it as it maps the
categories of PMD and SpotBugs.

| SDK category | ForePass category |
|---|---|
| Security | Code security (1) |
| Performance | Performance and resources (8) |
| Maintainability, Usage | Maintainability (6) |
| Design, Documentation, Naming | Guide conformance (12) |
| Reliability, Globalization, Interoperability | Logic correctness (19) |

Security Code Scan is code security. Most Roslynator rules are
maintainability. Eight are performance, such as `RCS1077`, since Roslynator's
authors filed them there up to release 4.3.0. Three dispose rules, `CA2000`,
`CA2213`, and `CA1001`, are in the performance and resource category too. The
rules in [Logic rules](#logic-rules) are logic correctness, whatever their
analyzer's category.

A compiler warning about a deprecated API, such as `CS0618`, is
maintainability, and so is a runtime API that .NET made obsolete, such as
`SYSLIB0011`. So is a warning about code that nothing uses, such as
`CS0168`, and a warning about a documentation comment, such as `CS1591`. Each
other compiler warning is logic correctness, such as `CS8602` for a possible
null dereference.

The Visual Basic compiler's warnings, `BC4` and four digits, take the category
of their C# counterparts. For example, `BC40000` for a deprecated API and
`BC42024` for an unused local are maintainability. `BC42104`, for a variable
used before it gets a value, is logic correctness. A number in the
`NoWarn` list of a Visual Basic project names a `BC` warning, so hiding one
gets a note. In a `Directory.Build.props` file, a number of five digits names
a Visual Basic warning, and a shorter one names a C# warning. A number in an
F# project names an F# warning, which no analyzer of the image reports.

The maintainability (6) and performance (8) categories are notes, so they
never fail a run. The setting `note_categories` can keep the compiler's level
for either one. See [Configuration](configuration.md).

### Taste rules

Style and naming rules are taste. These are the SDK's naming rules and
Roslynator's style and naming rules. Roslynator 5 gives its rules no category,
so the labels come from its release 4.3.0. A newer Roslynator rule is style
when it only applies a style option that you choose, such as
`roslynator_enum_flag_value_style` for `RCS1254`. Taste rules run in the
build, but the report omits their findings. The setting
`taste_rules = "report"` reports them.

### Rules that stay off

- A FadeOut descriptor, such as `RCS1015FadeOut`, marks characters inside a
  finding that its parent rule reports, for an editor to fade.
- `ROS0003` reports that an enabled rule lacks its option. It describes the
  analyzer configuration, not your code.
- The SDK turns `CS1701` and `CS1702` off in each C# project, for a reference
  that the build's unification resolves.
- The SDK also turns `CS8002` off in each C# project for .NET, since .NET
  ignores strong names. The warning reports a reference with no strong name.
- The Visual Basic SDK turns ten warnings off in a project that sets no
  `NoWarn`: `BC41999`, `BC42016` to `BC42022`, `BC42032`, and `BC42036`. They
  report implicit conversions and late binding, which a project with
  `Option Strict Off` uses on purpose. A project that sets its own `NoWarn`
  gets these warnings back, and ForePass reports them. The Visual Basic
  targets also turn `BC41997` off for .NET, as the C# targets do for `CS8002`.
- Roslynator marks some rules as disabled or obsolete, and their release
  holds no analyzer for them.

Roslynator reads a documentation comment only in a project that sets
`GenerateDocumentationFile`. Some of its rules need an option in your
`.editorconfig`, such as `roslynator_configure_await` for `RCS1090`. ForePass
honors such an option, since it describes a style and hides nothing.

Each project that builds writes a SARIF log, even with no finding. The image
writes each log into a folder that names its project file, outside the copy of
the target. So two projects with one name keep their own findings, and a SARIF
file in the target cannot pass as a log. When no log parses, the check did not
complete. A project whose restore or build failed is named as not checked, so an
earlier finding in it is not reported as fixed. When one log does not parse, its
project counts as not checked.

## Rules that report one line

Two analyzers often report one line with a wider or narrower scope. The merged
view counts the line once and names each rule. A suppression or an accepted risk
of one rule covers only that rule, since no two rules here have exactly one
scope. For example, `SCS0018` reports any path that reaches a file, and `CA5389`
only a path from an archive.

| Issue | Rules |
|---|---|
| SQL injection | `CA2100`, `CA3001`, `SCS0002` |
| Cross-site scripting | `CA3002`, `SCS0029` |
| File path injection | `CA3003`, `CA3011`, `CA5389`, `SCS0018` |
| Command injection | `CA3006`, `SCS0001` |
| Open redirect | `CA3007`, `SCS0027` |
| XPath injection | `CA3008`, `SCS0003` |
| Insecure randomness | `CA5394`, `SCS0005` |
| Weak cryptography | `CA5350`, `CA5351`, `SCS0006`, `SCS0010` |
| LDAP injection | `CA3005`, `SCS0026`, `SCS0031` |
| Cipher mode | `CA5358`, `SCS0013` |
| Certificate validation | `CA5359`, `SCS0004` |
| Request forgery | `CA5391`, `SCS0016` |
| XSLT script | `CA3076`, `SCS0011` |
| Deserialization | `CA2326`, `SCS0028` |
| `DataSet.ReadXml` | `CA2351`, `CA5366` |
| Constant comparison | `CA2242`, `RCS1215` |
| Value compared to null | `CA2265`, `CS0472`, `RCS1166` |
| LINQ call | `CA1827`, `CA1829`, `RCS1077` |
| `StringBuilder.Append` call | `CA1846`, `RCS1197` |
| A name that `nameof` replaces | `CA1507`, `RCS1015` |
| A throw that loses the stack trace | `CA2200`, `RCS1044` |
| A null check that `ThrowIfNull` replaces | `CA1510`, `RCS1255` |
| An `Any()` that a count replaces | `CA1860`, `RCS1080` |
| A documentation comment that names no parameter | `CS1572`, `CS1711`, `RCS1263` |
| A member that nothing uses | `CS0067`, `CS0169`, `CS0414`, `RCS1213` |
| A possible null dereference | `CS8602`, `RCS1202` |

Each group keeps one category. So a rule beside a rule of another category stays
apart, such as `RCS1246`, a maintainability note, beside `CA1826`, a performance
rule. `RCS1077`, a performance rule, also stays apart from ForePass's Opengrep
rule for a sort that a second sort discards, which is a logic rule. So do
`CA1052` and `RCS1102` for a class that can be static, since the SDK files
`CA1052` under design.

## Logic rules

The runner also reports the rules that find a likely logic defect, for
taxonomy row T19-01. Each finding of one is in category 19, "Logic correctness". The image runs each as a warning at least. The rules were listed from the analyzer packages in the image.

| Defect | Rules |
|---|---|
| A test that is always true or always false | `CA1508`, `CA2013`, `CA2242`, `CA2265`, `RCS1165`, `RCS1166`, `RCS1215`, `CS0472`, `CS1718` |
| An assignment that does nothing | `CA2245`, `CA2246`, `CS1717` |
| A call with the wrong argument | `CA2017`, `CA2018`, `CA2023`, `CA2241`, `CA2247`, `CA2248`, `CA2260`, `CA2261`, `CA2264`, `RCS1256` |
| A cast that always fails | `CA2021` |
| A read that may stop short | `CA2022` |
| Infinite recursion | `CA2011` |
| A value that repeats or a flag that is not defined | `CA2244`, `RCS1157`, `RCS1234` |
| A bitwise operator where a logical one was meant | `RCS1130`, `RCS1233` |
| A field marked `ThreadStatic` that does not act as one | `CA2019`, `CA2259` |
| A null that the caller does not expect | `RCS1202`, `RCS1210` |

Roslynator's `RCS1200`, a second `OrderBy` that discards the first sort,
does not fire on the .NET 10 SDK, even on its own documented sample. The
Opengrep rule `forepass.logic.csharp.orderby-discards-sort` checks that pattern
instead. A target that turns one of these rules off gets a note, like any other
disabled rule.

The converter reads the rule, the file, the line, and the message. It never reads a code snippet, so no source text reaches a report.

## Web.config files and .aspx pages

Security Code Scan checks a project's Web.config files and its .aspx pages. It
reports request validation, event validation, and view state settings that
weaken ASP.NET, as rules SCS0021 to SCS0024 and SCS0030. It reads these files
only when the build passes them to it as additional files. So ForePass adds
each `web.config`, `Web.config`, and `.aspx` file under the project, outside
`bin` and `obj`.

Security Code Scan names the file and line of such a finding in its message
alone. ForePass reads them from there. The message in your report keeps the
rule's text and drops the quoted line, since the line can hold a value from the
file.

## Findings about the whole assembly

An analyzer can report a finding about the whole assembly, with no file. For
example, CA1824 reports an assembly that holds a strongly typed resource class
and has no `NeutralResourcesLanguage` attribute. The folder of each log names
its project file, so ForePass names that project file, with no line.

## Razor files

The .NET SDK compiles `.razor` and `.cshtml` files into C# at build time, so
the analyzers check their code too. Each finding points at the line of the
Razor file. In a test build, `CS1718`, a comparison of a variable with itself,
showed at line 3 of `Counter.razor`, in category 19. A Razor file is checked
only when the run grants the restore or an offline build, as above, because
the runner builds the project.

The runner drops plain compiler errors, such as `RZ1027` for a missing `)` or `CS0029` for `if (total = 1)`. Such an error already fails your own build. When the restore or build of a project does not complete, the run message names the project. It also says that the findings cover only the code that compiled. It names the codes of the errors, such as `CS0101`, but never their text, which can quote your code. A project for the .NET Framework fails with `MSB3644`, since the Linux SDK has no reference assemblies for it.

## Settings that hide findings

The analyzers run inside the target's own build, so the target's build
settings can hide findings. ForePass handles each kind of setting in its own
way.

A setting that disables the analyzers for the whole build does not apply.
Examples are `RunAnalyzers`, `EnableNETAnalyzers`, `AnalysisModeSecurity`, and
`TreatWarningsAsErrors`. The image's `scan.rsp` passes these as global
properties, which a project file cannot change.

ForePass raises a `WarningLevel` below 4 to 4. A level of 0 hides every
analyzer warning, and a level below 3 hides the compiler's logic warnings, such
as `CS1718`. ForePass also passes `-noAutoResponse` to each project's build, so a
`Directory.Build.rsp` in the target adds no switch. The SDK refuses that switch
for a file-based program, but it reads no `Directory.Build.rsp` for one.

A setting for one rule still applies, and the report shows it. Examples are the
severity `none` or `silent` in an `.editorconfig`, a `NoWarn` list, a rule set,
and a global config. ForePass compares each project's log with the log of the
image's own stub build. It reports each analyzer rule that the target lowered or
disabled as a `dotnet.analyzer-disabled` note on the project file. A target can
lower a rule to the severity `suggestion`, but the finding keeps the level of
ForePass's own configuration.

ForePass also reads each `.editorconfig`, global config, rule set, and `NoWarn`
list of the target. A note then names the file that disables a rule, and the
log adds no second note for that rule.

The log keeps no trace of the compiler's own logic warnings, such as `CS1718`,
once a setting hides them. So after each compile, the build records the inputs
that the compiler received. These are the final `NoWarn` list, the warning
level, the rule set, the response files, and each config file. ForePass reads
those files, and the rule sets and response files that they name. Each rule that
they hide gets a note on the project file. A file outside the copy of the
target, such as a link that points elsewhere, is not read.

A project can still keep the analyzers out of its build, such as with
`TreatAsLocalProperty`. Its log then lacks the rules of the stub's log, so
ForePass names the project as not checked. A project that writes no log is not
checked either. That includes a project outside each solution, and an F#
project, since the analyzers read only C# and Visual Basic. Roslynator reads
only C#, so a Visual Basic project needs only the Security Code Scan rules and
some CA rules.

## File-based programs

The .NET 10 SDK can run a C# file with no project, a file-based program, with
`dotnet run app.cs`. ForePass builds each such file on its own, after the
projects, with the same analyzers and network grant (#548). A file counts as a
program when it starts with a `#!` line. It also counts when a `#:` directive,
such as `#:package` or `#:include`, comes before its first line of code. A
comment can come before the directive.

A program with no such line looks like any other C# file. Name it in the
setting `dotnet_file_programs`, in the per-target `forepass.toml`:

```toml
dotnet_file_programs = ["tools/report.cs"]
```

The SDK builds a program through a virtual project, the program's path with
`.csproj` added. ForePass reports a finding about the whole program on the
program's file, as it does on a project file. A program beside a real project
file of that name, such as `app.cs.csproj`, is named as not checked, since the
two would share a log.

The SDK's virtual project sets `PublishAot`, which adds the package of the AOT
compiler to the restore. The scan builds and never publishes, and ForePass
reports no rule of the AOT analyzers. So ForePass passes
`-p:PublishAot=false`, and a program needs no package from the network unless
it names one with `#:package`.

A directive can set a property, such as `#:property NoWarn=CA2000`. ForePass
reads the compiler's inputs of a program as it does for a project, so hiding a
rule this way gets a note. A directive cannot change the image's global
properties, such as `RunAnalyzers`.

## Analyzers that fail

An analyzer can throw an exception while it checks a project. It then stops for
that code, so some of its findings can be missing. The compiler logs each such
failure as `AD0001`. ForePass reports each analyzer that failed as a
`dotnet.analyzer-failed` note on the project file (#549). The note names the
analyzer and the type of its exception. It never quotes the exception's message
or stack trace, which can hold any text.

The compiler's message also lists the rules of the analyzer that failed. When
ForePass reports one of those rules, the scan can miss a finding. The run's
message then names the project as not checked in full. So a later run does not
count a finding there as fixed when that finding is missing. When ForePass
reports none of them, as for an analyzer that your project adds, the note says
that the scan lost no finding. A message with no list of rules counts as a
possible loss (#550).

The compiler also warns when a tool does not run. Each code below is the C#
compiler's, and the Visual Basic compiler's is in parentheses:

- `CS8784` or `CS8785` (`BC42501` or `BC42502`): a source generator threw.
- `CS8032` (`BC42376`): the compiler cannot create an analyzer.
- `CS8034` (`BC42378`): an analyzer assembly cannot load.
- `CS9057` (`BC42506`): an analyzer assembly needs a newer compiler.

Each warning is a finding on the project file, and needs no note. The report
keeps the text before the exception's message, and an assembly's file name.

A generator can drop code that the analyzers read, and its message names only a
short type name. So a generator that fails leaves its project not checked in
full, whoever added it. An analyzer assembly counts only when it loads from a
folder of the image, `/usr/share/dotnet/` or `/forepass/`, or when its message
names no path. An assembly of your project loses no finding that ForePass
reports. ForePass compares each log with the image's own build, so an image
rule that did not run still names the project as not checked.

Security Code Scan 5.6.7 fails this way on a controller when the project lacks
an attribute that its config for `SCS0012` names. An ASP.NET MVC project always
has them, but a project with stand-in types can lack one.

The build runs the target's own code. So ForePass shows the settings that hide
findings, but it cannot make a hostile build honest.

## Generated code

Some analyzers skip code that a marker calls generated. Roslyn knows four
markers:

- A file name such as `Digest.g.cs` or `Strings.Designer.cs`.
- An `<auto-generated>` comment at the top of a file.
- `generated_code = true` in an `.editorconfig`.
- The `[GeneratedCode]` attribute.

A marker on code that a person wrote hides the findings of the analyzers that
skip generated code, such as Security Code Scan and Roslynator. The setting
`dotnet_generated_code` decides what happens. With `"check"`, the default, each
`.editorconfig` of the copy ends with `generated_code = false`. So the
analyzers check each file, except the output of a source generator under a
project's own `obj` folder. No setting reaches the `[GeneratedCode]` attribute, so ForePass reports
each file that holds it as a `dotnet.generated-code` note.

With `"skip"`, the markers apply, and ForePass reports each marked file as a
note. Set it in the per-target `forepass.toml` or the global configuration:

```toml
dotnet_generated_code = "skip"
```

## A note on the lock

The .NET analyzers run inside the target build. Unlike the other runners, which
run in a sealed container the target cannot change, a target can turn these
analyzers off. That is inherent to how .NET analysis works. The value is that
the analyzers assert outcomes a reading of the source cannot, and the runner
makes any disabling visible.

## Run it

```bash
forepass code <FOLDER>
```

The .NET runner is part of the code track. Suppress a noisy rule in
`forepass.toml`, the same way as any runner, by its rule identifier.

```toml
[[suppressions]]
rule = "RCS1021"
paths = ["legacy/"]
```

## Suppression comments

The setting `inline_suppressions` decides whether this tool honors its own
suppression comment, `#pragma warning disable` or `[SuppressMessage]`. The default honors it, and the modes
`forepass` and `never` ignore it. In every mode, each comment is a finding of
rule `forepass.suppression-comment`. The [configuration page](configuration.md)
describes the modes.
