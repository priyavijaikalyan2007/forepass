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

A finding's rule is the native analyzer identifier, so it matches the vendor
documentation.

- The built-in .NET security rules, such as `CA3001` for SQL injection and the
  `CA5xxx` cryptography rules. The security category is set to run in full, so
  rules that are off by default still run.
- Security Code Scan, whose rules carry the `SCS` prefix.
- Roslynator, whose rules carry the `RCS` prefix. Most are in the
  maintainability category, so the runner reports them as notes. Eight are in
  the performance category, such as `RCS1077`, since Roslynator's authors filed
  them there up to release 4.3.0. Some find a likely logic defect, such as
  `RCS1215`, and are in the logic category.

  Roslynator gives some rules the default severity Hidden,
  such as `RCS1005`. A build never reports a Hidden rule, so ForePass does not
  report these rules.
- The built-in .NET performance rules, in the `CA18xx` range, such as `CA1822`
  and `CA1850`. They run their recommended set and cover the performance
  category. They are reported at the note level, so they never fail a run.
- Three dispose rules, for a resource acquired and never released: `CA2000`,
  `CA2213`, and `CA1001`. Their categories stay off, so the image enables each
  one by its ID, in `containers/dotnet/forepass.globalconfig`. They are in the
  performance and resource category, so they are reported at the note level,
  and they never fail a run.

The setting `note_categories` can keep the compiler's level for two categories. The maintainability category (6) holds most Roslynator rules. The performance and resource category (8) holds the performance and dispose rules, and Roslynator's performance rules. See
[Configuration](configuration.md).

Design, style, and naming rules stay off, so they add no noise.

Roslynator reads a documentation comment only in a project that sets
`GenerateDocumentationFile`. Some of its rules need an option in your
`.editorconfig`, such as `roslynator_enum_flag_value_style` for `RCS1254`.
ForePass honors such an option, since it describes a style and hides nothing.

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

Each group keeps one category. So a rule beside a rule of another category stays
apart, such as `RCS1246`, a maintainability note, beside `CA1826`, a performance
rule. `RCS1077`, a performance rule, also stays apart from ForePass's Opengrep
rule for a sort that a second sort discards, which is a logic rule.

## Logic rules

The runner also reports the rules that find a likely logic defect, for
taxonomy row T19-01. Each finding of one is in category 19, "Logic correctness". It keeps the analyzer's level, a warning, so it does not fail a run on its own. The rules were listed from the analyzer packages in the image.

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

`containers/dotnet/forepass.globalconfig` enables each CA and RCS rule by its
ID. Roslynator's `RCS1200`, a second `OrderBy` that discards the first sort,
does not fire on the .NET 10 SDK, even on its own documented sample. The
Opengrep rule `forepass.logic.csharp.orderby-discards-sort` checks that pattern
instead. The three CS rules are compiler warnings, which are on by default. A target
that turns one of these rules off gets a note, like any other disabled rule.

The runner never reports a plain compiler diagnostic, such as a `CS` warning,
because that would flood a security report. The converter reads the rule, the file, the line, and the message. It never reads a code snippet, so no source text reaches a report.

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
properties, which a project file cannot change. ForePass raises a
`WarningLevel` below 4 to 4. A level of 0 hides every analyzer warning, and a
level below 3 hides the compiler's logic warnings, such as `CS1718`. ForePass
also passes `-noAutoResponse`, so a `Directory.Build.rsp` in the target adds no
switch.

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
