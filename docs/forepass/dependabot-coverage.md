<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: ddef682a-2fcc-4a33-8cc3-a944eddb2608
Created: 2026
-->

<!-- AGENT: User documentation for the Dependabot coverage check. -->

# Dependabot coverage

Dependabot opens update pull requests only for the folders that an entry of
`.github/dependabot.yml` names. A manifest in another folder gets no update,
so its dependencies can fall behind without notice. This happens when a
project adds a module or an image after it wrote its Dependabot file. The
check runs inside ForePass, when the target has a Dependabot file.

| Rule | What it finds | Level | Category |
|---|---|---|---|
| `dependabot-coverage.unwatched-folder` | A folder with a manifest of an ecosystem that the file updates, which no entry of that ecosystem watches | Warning | 2, row T02-20 |
| `dependabot-coverage.unwatched-ecosystem` | An ecosystem with manifests in the target and no entry in the file | Note | 2, row T02-20 |
| `dependabot-coverage.thinly-watched-ecosystem` | An ecosystem whose entries watch under a quarter of its folders, with at least 20 unwatched | Note | 2, row T02-20 |

A project can update an ecosystem another way, such as with Renovate or by
hand. So an ecosystem with no entry is one note, at the `updates` key of the
Dependabot file, and not one finding for each folder.

## Thinly watched ecosystems

A project that updates an ecosystem another way often keeps one entry for a
small folder. Each other folder would then get its own warning, by the
hundred in a large repository. An ecosystem is thinly watched when its entries watch under a quarter of its manifest folders, and at least 20 folders are unwatched. For such an ecosystem, the check reports one note at the `updates` key in their place. The note gives
both counts and a few of the folders.

| Entries watch | Unwatched folders | Result |
|---|---|---|
| 0 of 301 folders | 301 | One note |
| 3 of 117 folders | 114 | One note |
| 1 of 11 folders | 10 | A warning for each folder, as fewer than 20 are unwatched |
| 104 of 139 folders | 35 | A warning for each folder, as most folders are watched |

The counts omit the folders that `exclude-paths` or the fixture rule
omits. The cut is a judgment, from the runs on public projects in
research step 11.

To report each folder instead, set
[`dependabot_thin_coverage`](configuration.md#settings):

```toml
dependabot_thin_coverage = "each"
```

To have Dependabot update the folders, add them to the `directories` of an
entry. An entry's `exclude-paths` reaches only folders below its own, so it
cannot omit a sibling folder.

A ForePass comment in a manifest, or a suppression for its path, silences
the warning for that folder only. Once the folders become one note, they do
not silence the note. If another tool updates the folders, silence the note
with a ForePass comment on the line above `updates:`:

```yaml
version: 2
# forepass:ignore dependabot-coverage.thinly-watched-ecosystem -- Renovate updates the packages
updates:
```

Or use a suppression in `forepass.toml`:

```toml
[[suppressions]]
rule = "dependabot-coverage.thinly-watched-ecosystem"
paths = [".github/dependabot.yml"]
reason = "Renovate updates the packages"
```

## Ecosystems

For each ecosystem, the check follows Dependabot's own file fetcher, as of
dependabot-core commit f34ccb4 of 19 December 2026:

| Ecosystem | What an entry for a folder watches |
|---|---|
| `maven` | The folder's `pom.xml`, each module that it lists, also in a profile, and each parent pom that `<relativePath>` names. It follows each module and parent in turn |
| `docker` | Each file in the folder whose name holds `dockerfile` or `containerfile`, in any case. Dependabot does not read subfolders |
| `github-actions` | The workflows in `.github/workflows`, when an entry names the root folder, `/` |
| `npm` and `bun` | The folder's `package.json`, and the packages of its workspaces: `workspaces` in `package.json`, `packages` in `lerna.json`, and `packages` in `pnpm-workspace.yaml` |
| `pip` and `uv` | The folder's `pyproject.toml`, `setup.py`, `setup.cfg`, `Pipfile`, and requirement files. The requirement files one folder down. Each file that a requirement file includes with `-r` or `-c`. A `uv` entry also reads the members of the folder's uv workspace, less `exclude` |
| `nuget` | The solutions, `.proj` files, and projects of the folder, or of the folder of each solution that holds its projects. The projects that they list. Each project that those projects reference, in turn |
| `gomod` | The folder's `go.work` and the `go.mod` of each module that its `use` directives name. Without a `go.work`, the folder's `go.mod` |
| `gradle` | The folder's build and settings files. Each subproject that the settings `include`. `buildSrc` and each `includeBuild`, in turn. The folder's version catalogs, and its `apply from` scripts whose name holds `dependencies` |
| `docker-compose` | Each file in the folder whose name matches Dependabot's pattern, such as `compose.yaml`, `docker-compose.yml`, or `docker-compose.prod.yaml`. Dependabot does not read subfolders |
| `cargo` | The folder's `Cargo.toml` and the `Cargo.toml` of each member of its `[workspace]`, less `exclude` |

Some ecosystems read the same manifests. An `npm` entry and a `bun` entry both
read `package.json`, so a folder that an entry of either one reaches is
watched. The same holds for `pip` and `uv`.

### npm and bun

A `package.json` counts as a manifest when `dependencies`,
`devDependencies`, or `optionalDependencies` lists a package. Those are the
sections that Dependabot's parser reads. A `package.json` that only sets
`"type": "module"` has nothing to update.

A workspace pattern matches as Dependabot matches it:

| Pattern | Matches |
|---|---|
| `packages/a` | That one folder |
| `packages/*` | Each folder one level under `packages`, except a name that starts with a dot |
| `packages/**` | Each folder at any depth under `packages`, but not `packages` itself |
| `packages/!(skip)` | Each folder under `packages` except `skip`, in Yarn's syntax |
| `!packages/skip` | Nothing. Dependabot does not read a negated pattern |

A path dependency, such as `"lib": "file:../lib"`, is not watched.
Dependabot fetches it as a support file, and does not update its
dependencies.

Dependabot reads `pnpm-workspace.yaml` only when the project uses pnpm. The
check reads it whenever it is in the folder, so it may count a folder as
watched where Dependabot would not.

### pip and uv

A requirement file is a `.txt` or `.in` file whose path, below the entry's
folder, holds `requirements`, such as `requirements-dev.txt` or
`requirements/base.txt`. A file with another name counts when a requirement
file includes it. A Python file counts as a manifest when it lists a
dependency in a part that Dependabot's parser reads:

| File | Parts |
|---|---|
| A requirement file | A line that names a package, such as `flask==3.0` or `requests` |
| `pyproject.toml` | `project.dependencies`, `project.optional-dependencies`, `dependency-groups`, and Poetry's dependencies, other than `python` |
| `setup.py` | `install_requires`, `setup_requires`, `tests_require`, or `extras_require` |
| `setup.cfg` | The same keys |
| `Pipfile` | `packages` or `dev-packages` |

A `pyproject.toml` with only `build-system.requires` is not a manifest,
although Dependabot reads that part too. Nearly every `pyproject.toml` has
one, and it seldom pins a version.

A path dependency, such as `-e ./core` in a requirement file, is not
watched. Dependabot fetches it as a support file, and does not update its
dependencies.

### nuget

Dependabot first moves each named folder up to the solutions that hold its
projects. An entry for `/src/App`, whose project is in `All.sln` at the root,
reads every project of `All.sln`. From each such folder, it reads:

- each `.sln`, `.slnx`, and `.proj` file there, and the projects that they
  list
- each `.csproj`, `.vbproj`, and `.fsproj` file there
- each project that those reference with `<ProjectReference>`, in turn

A project counts as a manifest when it has a `<PackageReference>`, or a
`packages.config` beside it. A `Directory.Packages.props` counts when it has a
`<PackageVersion>`, and is watched when a watched project sits below it.

Dependabot evaluates projects with MSBuild. ForePass reads them as text, so a
reference with an MSBuild property, such as `$(RepoRoot)/lib/Lib.csproj`,
stays unresolved. Each project below that folder then counts as watched, so
the check reports less, never more. It does not read `global.json`,
`dotnet-tools.json`, or file-based apps, a `.cs` file with `#:package`
lines.

### gomod

A `go.mod` counts as a manifest when it has a `require` directive. Dependabot does not follow a `replace` directive to another module in the repository. So such a module needs its own entry, or a `go.work` that uses it. A `use`
path outside the entry's folder is not read.

### gradle

A build file counts as a manifest when it pins a version itself. It can pin a `"group:name:version"` string, a `version` in a map, or a plugin with a `version`. A build file that names only projects and catalog aliases, such
as `api(libs.guava)`, has nothing to update. Dependabot updates the catalog.

A version catalog counts when it has `libraries` or
`plugins`. Dependabot reads subprojects only from `include` calls with
quoted names, and a `projectDir` override. A settings file that names
subprojects another way, such as a custom function, leaves them unwatched.
A subproject's build file must have the same name as the root build file,
such as `build.gradle.kts`, as Dependabot looks for that name only.

When an `include` argument is code, such as `include it.name` in a loop,
ForePass cannot read it without Gradle. Each build file below that folder
then counts as watched.

### docker-compose

A Compose file counts as a manifest when a service under `services` names an
`image`. A service with only `build` has no image to update. The `docker`
ecosystem reads Dockerfiles only, so a Compose file needs a
`docker-compose` entry.

### cargo

A `Cargo.toml` counts as a manifest when `[dependencies]`,
`[dev-dependencies]`, `[build-dependencies]`, a target's tables, or
`[workspace.dependencies]` lists a crate. A member glob such as `crates/*`
matches the folders one level under `crates`.

A crate that the workspace reaches only as a path dependency is not watched.
Cargo makes it a workspace member, but Dependabot fetches it as a support
file and does not parse it. List it in `members` to have it updated. A
`[workspace]` with no `members` key is the exception: Dependabot then reads
its path dependencies as members.

## Test fixtures

The check does not report a manifest in a test fixture folder:

- a folder named `fixtures`, `__fixtures__`, `test-fixtures`, or `testdata`
- a folder named `snippets`, which holds code fragments for documentation
- a test source set of Maven or Gradle: `src/test`, `src/it`,
  `src/testFixtures`, or `src/` and a name that ends in `Test`, such as
  `src/integTest`

Such a manifest exists for a test or a document, and an update pull request
for it would only be noise. The runner's note in `summary.md` counts the manifests that
it omitted. To report them too, set
[`dependabot_test_fixtures = true`](configuration.md#settings).

## Entries

An entry names its folders with `directory` or `directories`. A leading or
trailing `/` does not matter. `directories` takes globs:

| Glob | Matches |
|---|---|
| `/services/*` | Each folder one level under `services` |
| `/services/**` | `services` and each folder under it |
| `/**` | Each folder |

An entry's `exclude-paths` leaves files and folders out on purpose. They are
relative to the entry's folder. The check does not report a manifest that an
entry omits.

## Where the finding lands

The finding lands in the first manifest of the folder:

- in a `pom.xml`, on the `<project>` line. A comment can sit between the XML
  declaration and that line.
- in a `.csproj`, `.vbproj`, `.fsproj`, `.props`, or `.config` file, on the
  root element. A comment can sit between the XML declaration and it.
- in any other manifest, on the first line that is not blank and does not
  start with `#`. In a `package.json`, that is line 1.

## Comments

Put a [ForePass comment](configuration.md#the-forepass-comment) on the line
above the finding. In a `pom.xml`, the words after the rule are the reason:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!-- forepass:ignore dependabot-coverage.unwatched-folder this sample module is never deployed -->
<project xmlns="http://maven.apache.org/POM/4.0.0">
```

In another file, put the comment at the top, in the file's comment syntax,
with the reason after `--`. The comment drops the finding on its own line and on the line below. So it works when the finding lands on the comment and when it lands under it:

```toml
# forepass:ignore dependabot-coverage.unwatched-folder -- this crate is an example
[package]
```

```go
// forepass:ignore dependabot-coverage.unwatched-folder -- this module is a local tool
module example.com/tool
```

JSON holds no comment. To omit a folder with a `package.json`, use
`exclude-paths` in the entry, which omits it for Dependabot too, or a
[suppression](configuration.md) in ForePass's settings:

```toml
[[suppressions]]
rule = "dependabot-coverage.unwatched-folder"
paths = ["examples/"]
```

To leave a folder out for Dependabot too, use `exclude-paths` in the entry.

## What it does not check

- An ecosystem other than those above, such as `pre-commit`,
  `rust-toolchain`, `dotnet-sdk`, `gitsubmodule`, or `mix`. An entry for one
  of them is ignored.
- A folder that only a `target-branch` entry watches. The check reads each
  entry as if it watched the default branch.
- Renovate's settings

## Run it

```bash
forepass code <FOLDER>
```
