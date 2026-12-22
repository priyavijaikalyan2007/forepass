<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 17b7fb81-3c41-48f7-90b2-8b73ccb2091b
Created: 2026
-->

<!-- AGENT: User documentation for the JaCoCo import, its report search, and its coverage limit. -->

# JaCoCo coverage import

JaCoCo measures which lines of Java code a test run executes. The JaCoCo
import of the code track reads the XML report that a project's own build
wrote, and gives the line coverage of each module. It runs no tests and no
tool. It reads each report as data.

The import runs by default. With no limit set, it reports no finding, and its
note gives each report's coverage, such as `62% of 100 lines`. Row T10-04 of
the taxonomy, coverage below a limit, is a taste check. So a finding appears
only when the setting `coverage_minimum` sets a limit:

```toml
coverage_minimum = 80
```

Then each report below the limit is a warning of rule
`jacoco.coverage-below-minimum`, in category 10. The finding names the report.
It sits on the module's `pom.xml`, `build.gradle`, or `build.gradle.kts`. When
the module has none, it sits on the nearest build file in a folder above.

Git often ignores the build output folder, and a run drops each finding in a path
that the scan scope excludes. So the finding sits on the report itself only
when the scan reads that path. When it cannot sit anywhere, the note says so.

## Where the reports come from

The import looks for these files in the target folder:

- `jacoco.xml`, which the `report` and `report-aggregate` goals of
  jacoco-maven-plugin write, by default in `target/site/jacoco/` and
  `target/site/jacoco-aggregate/`.
- An XML file in a `reports/jacoco/` folder. Gradle's JaCoCo plugin writes its
  reports there, by default in `build/reports/jacoco/<task>/`.

It also reads the reports in the Java build's copy of the target, when the
target's own build command ran there. A report from that run replaces an older
report at the same path. See [Java build](java-build.md).

The setting `jacoco_reports` names more reports, as paths relative to the
target root:

```toml
jacoco_reports = ["coverage/jacoco.xml"]
```

A report that the setting names is read even in a folder that git ignores.

A report reflects the build that last wrote it, so the note gives the time of
its last test session. A module that the setting `exclude_paths` or a
`.forepassignore` file excludes is not read, and the note counts it.

## What the import reads

A JaCoCo XML report ends with one `counter` element for each kind of
coverage. The import reads the `LINE` counter of the whole report, which
counts the missed and covered lines. A module whose report holds no lines
counts as fully covered.

The import reads the report with a streaming parser. It never fetches the
report's DTD, and it refuses a file that declares an entity. A file that is
not a JaCoCo report is named in the note, and the import reads the others.

## Settings

| Setting | Values | Default |
|---|---|---|
| `coverage_minimum` | A line coverage limit in percent, from 0 to 100 | None, so no finding |
| `jacoco_reports` | More report paths, relative to the target root | None |

See [Configuration](configuration.md).
