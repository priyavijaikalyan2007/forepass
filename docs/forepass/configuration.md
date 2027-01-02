<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: eacb47ea-715d-44a0-8da6-d679cf609ee9
Created: 2026
-->

<!-- AGENT: User documentation for the ForePass configuration hierarchy. -->

# Configuration

ForePass reads configuration from three layers. A later layer overrides an
earlier one.

1. A global file. It suggests defaults for a machine or a continuous
   integration runner. It is optional.
2. The per-target file, `forepass.toml` at the root of the target.
3. Optional per-folder files, each a `forepass.toml` in a folder below the
   target root. Each one acts only on its own folder.

Each file is TOML. ForePass never guesses a value that a file can state.
`run.json` lists each file that a run read, in the key `config_files`.

## Where each file lives

The global file is `config/global.toml` beside `tools.lock`. In a checkout,
that is the repository root. In an installed wheel, it is the folder
`forepass/_bundle` of the installation, and an upgrade replaces it. So for an
installed wheel, keep your own global file elsewhere and name it with
`--global-config`. The file that ships holds only comments, so it changes
nothing until you set a value in it.

The option `--global-config <PATH>` of
`forepass code` names another global file in its place, such as one for a
team. ForePass then reads that file and not `config/global.toml`. A path that
does not exist stops the run.

The per-target and per-folder files live in the target. For a target at
`~/Work/project/apps`, the per-target file is `~/Work/project/apps/forepass.toml`,
and `~/Work/project/apps/web/forepass.toml` is a per-folder file. ForePass looks
for per-folder files in every folder of the target, except the default
excluded folders, such as `node_modules`, and folders reached through a link.
It also skips each folder out of the scan scope. That is a folder that git ignores, a folder in `exclude_paths`, or a folder that a wider per-folder file excludes.
So a vendored project's own `forepass.toml` never changes or stops a run.

## Which layer wins

The target's files describe the target, so they win over the global file. The
global file holds the limits that protect the machine that runs the tools.

- A neutral setting, such as `scan_ignored_files`, takes the value of the last
  layer that sets it. The per-target file replaces a global value.
- The target also decides its own `budget`, `inline_suppressions`,
  `note_categories`, and `unconfigured_checks`. The per-target file replaces a
  global value. The global
  value applies to each target that sets none.
- A list, such as `exclude_paths`, joins the values of every layer.
- A permission comes from the per-target file only.
- `min_tool_age_days` and `request_rate` take the strictest value that any
  layer sets. A global file can require more days for the seven-day rule, and
  no target can lower it.

## Suppression entries

A `[[suppressions]]` entry drops a known-noise finding from later runs. Each
field that an entry sets narrows it, and a finding must match each one.

| Field | What it matches | Required |
|---|---|---|
| `rule` | A rule identifier, or `"*"` for any rule | Yes |
| `tool` | The tool that reported the finding | No |
| `version` | The tool's version in `tools.lock`. The entry stops applying when the pin changes | No |
| `message` | A text that the finding's message holds | No |
| `paths` | A list of path prefixes, such as `["vendor/"]`. With no `paths`, the entry covers every path | No |

ForePass checks each entry when it loads the file. Any other field, a field of
the wrong type, an empty list of paths, or an entry with no rule stops the run.
The error names the file, the entry, and the field. So a typo, such as `rul`
for `rule`, can never widen an entry to every rule.

```toml
[[suppressions]]
rule = "secret.aws"
version = "3.100.1"
paths = ["tests/fixtures/"]
```

No entry removes the record of a suppression comment or of a tool's ignore
file. The rules `forepass.suppression-comment` and `forepass.suppression-file`
stay in the report in each mode, even under `rule = "*"`.

## Per-folder files

A suppression of a rule also covers its twins, the rules of other tools that
report exactly its issue, per decision D40. For example,
`compose.duplicate-published-port` also covers
`dclint.no-duplicate-exported-ports`. A suppression that names a `tool` covers
only that tool. A template syntax error and a djLint structure rule, such as `djlint.T038`, merge in the view when they meet at one line. But each covers many defects, so a suppression of one never covers the other.

A per-folder file may set only `exclude_paths` and `suppressions`. Each path in
it is relative to its own folder, so it can never reach outside that folder.

```toml
# apps/web/forepass.toml
exclude_paths = ["generated/"]      # omits apps/web/generated

[[suppressions]]
rule = "example-noisy-rule"         # with no paths, it covers all of apps/web
```

A path with `..`, an absolute path, or a glob is refused, and the error names
the file.

## The permission rule

The layers follow one safety rule. A global or per-folder file may not grant a
permission.

- Only the per-target file may grant a permission. The permissions are the
  profiles, the network settings, the permitted hosted providers, the install
  consent, and the test tenants.
- A global or per-folder file that sets a permission is refused. The error
  names the layer and the setting.
- A per-folder file may narrow only the suppressions and the excluded paths.
  It may not set any other key.

This rule stops one global file from widening access to every target.

## Settings

| Setting | Kind | Who sets it | How layers combine |
|---|---|---|---|
| `output_folder` | Neutral | Any layer | A later layer replaces the value |
| `baseline_store` | Neutral | Any layer | A later layer replaces the value |
| `paths` | Neutral | Global or per-target | A later layer replaces the value |
| `suppressions` | Neutral | Any layer | The lists join, so a folder adds but never removes |
| `exclude_paths` | Neutral | Any layer | The lists join |
| `exclude_patterns` | Neutral | Global or per-target | The lists join |
| `scan_ignored_files` | Neutral | Global or per-target | A later layer replaces the value |
| `sql_dialect` | Neutral | Any layer | A later layer replaces the value |
| `postgres_image` | Neutral | Global or per-target | A later layer replaces the value |
| `container_runtime` | Neutral | Global or per-target | A later layer replaces the value. The variable `FOREPASS_CONTAINER_RUNTIME` wins over both |
| `template_files` | Neutral | Global or per-target | The lists join |
| `template_tags` | Neutral | Global or per-target | The lists join |
| `file_kinds` | Neutral | Global or per-target | The lists join |
| `template_filters` | Neutral | Global or per-target | The lists join |
| `template_tests` | Neutral | Global or per-target | The lists join |
| `message_format_files` | Neutral | Global or per-target | The lists join |
| `keycloak_themes` | Neutral | Global or per-target | The lists join |
| `freemarker_sanitizers` | Neutral | Global or per-target | The lists join |
| `freemarker_output_format` | Neutral | Global or per-target | A later layer replaces the value |
| `velocity_macros` | Neutral | Global or per-target | The lists join |
| `velocity_escapers` | Neutral | Global or per-target | The lists join |
| `velocity_html_templates` | Neutral | Global or per-target | The lists join |
| `velocity_block_directives` | Neutral | Global or per-target | The lists join |
| `velocity_substituted_templates` | Neutral | Global or per-target | The lists join |
| `pmd_extra_rules` | Neutral | Global or per-target | The lists join |
| `pmd_close_resource_types` | Neutral | Global or per-target | The per-target list replaces the global list |
| `pmd_close_resource_allowed_methods` | Neutral | Global or per-target | The lists join |
| `spotbugs_skip` | Neutral | Global or per-target | The lists join |
| `spotbugs_threshold` | Neutral | Global or per-target | The per-target value replaces the global value |
| `spotbugs_effort` | Neutral | Global or per-target | The per-target value replaces the global value |
| `errorprone_skip` | Neutral | Global or per-target | The lists join |
| `nullaway_annotated_packages` | Neutral | Global or per-target | The per-target list replaces the global list |
| `errorprone_suppressions` | Neutral | Global or per-target | The per-target value replaces the global value |
| `dependency_check_level` | Neutral | Global or per-target | The per-target value replaces the global value |
| `infer` | Neutral | Global or per-target | The per-target value replaces the global value |
| `plpgsql_check` | Neutral | Global or per-target | The per-target value replaces the global value |
| `java_build` | Neutral | Global or per-target | The per-target value replaces the global value |
| `template_accessibility` | Neutral | Global or per-target | The per-target value replaces the global value |
| `infer_skip` | Neutral | Global or per-target | The lists join |
| `coverage_minimum` | Neutral | Global or per-target | The per-target value replaces the global value |
| `jacoco_reports` | Neutral | Global or per-target | The lists join |
| `pit_no_coverage` | Neutral | Global or per-target | The per-target value replaces the global value |
| `pit_other_languages` | Neutral | Global or per-target | The per-target value replaces the global value |
| `tools_check_network` | Global | Global only | Not merged |
| `github_login` | Global | Global only | Not merged |
| `tools_check_nvd_cpe` | Global | Global only | Not merged |
| `tools_reviewed_lapse_on_release` | Global | Global only | Not merged |
| `tools_check_inactive_days` | Global | Global only | Not merged |
| `tools_check_inactive` | Global | Global only | Not merged |
| `pit_threads` | Neutral | Global or per-target | The per-target value replaces the global value |
| `pit_timeout_minutes` | Neutral | Global or per-target | The per-target value replaces the global value |
| `mutate_modules` | Neutral | Global or per-target | The per-target value replaces the global value |
| `mutate_classes` | Neutral | Global or per-target | The per-target value replaces the global value |
| `fuzz_minutes` | Neutral | Global or per-target | The per-target value replaces the global value |
| `fuzz_input_seconds` | Neutral | Global or per-target | The per-target value replaces the global value |
| `fuzz_memory_mb` | Neutral | Global or per-target | The per-target value replaces the global value |
| `fuzz_modules` | Neutral | Global or per-target | The per-target value replaces the global value |
| `fuzz_classes` | Neutral | Global or per-target | The per-target value replaces the global value |
| `maven_test_fixtures` | Neutral | Global or per-target | A later layer replaces the value |
| `dependabot_test_fixtures` | Neutral | Global or per-target | A later layer replaces the value |
| `dependabot_thin_coverage` | Neutral | Global or per-target | A later layer replaces the value |
| `java_build_classpath` | Neutral | Global or per-target | A later layer replaces the value |
| `java_build_profiles` | Neutral | Global or per-target | A later layer replaces the value |
| `java_build_maven_config` | Neutral | Global or per-target | A later layer replaces the value |
| `java_build_skip_plugins` | Neutral | Global or per-target | A later layer replaces the value |
| `java_build_gradle_version` | Neutral | Global or per-target | A later layer replaces the value |
| `tenancy` | Neutral | Global or per-target | A later layer replaces the value |
| `architecture` | Neutral | Global or per-target | A later layer replaces the value |
| `profiles` | Permission | Per-target only | A later layer replaces the value |
| `network` | Permission | Per-target only | A later layer replaces the value |
| `providers` | Permission | Per-target only | A later layer replaces the value |
| `install_consent` | Permission | Per-target only | A later layer replaces the value |
| `test_tenants` | Permission | Per-target only | A later layer replaces the value |
| `test_vm` | Permission | Per-target only | A later layer replaces the value |
| `sql_schema_order` | Permission | Per-target only | A later layer replaces the value |
| `dotnet_file_programs` | Permission | Per-target only | A later layer replaces the value |
| `sql_schema_command` | Permission | Per-target only | A later layer replaces the value |
| `java_build_command` | Permission | Per-target only | A later layer replaces the value |
| `java_build_image` | Permission | Per-target only | A later layer replaces the value |
| `budget` | Limit | Global or per-target | The per-target value replaces the global value |
| `request_rate` | Limit (ceiling) | Global or per-target | The run uses the lowest value any layer sets |
| `min_tool_age_days` | Limit (floor) | Any layer | The run uses the highest value any layer sets. The check of a Gradle release reads it |
| `inline_suppressions` | Limit | Global or per-target | The per-target value replaces the global value |
| `note_categories` | Limit | Global or per-target | The per-target value replaces the global value |
| `compose_hardening` | Limit | Global or per-target | The per-target value replaces the global value |
| `unconfigured_checks` | Limit | Global or per-target | The per-target value replaces the global value |
| `trufflehog_word_filter` | Limit | Global or per-target | The per-target value replaces the global value |
| `hidden_rules` | Limit | Global or per-target | The per-target value replaces the global value |
| `taste_rules` | Limit | Global or per-target | The per-target value replaces the global value |
| `dotnet_generated_code` | Limit | Global or per-target | The per-target value replaces the global value |

`min_tool_age_days` sets the age that a Gradle release's signature needs, from
7 days by default. The build scripts of the images read no setting, so each
Python image checks a fixed seven days, with pip's `--uploaded-prior-to P7D`.

No command reads these settings yet: `profiles`, `providers`,
`install_consent`, `test_tenants`, `budget`, and `request_rate`. They belong to commands that are not built yet. When a run finds one of them set, it names the setting in `summary.md`, under "Settings with no effect", and in `run.json`. So a setting that has no effect never goes unseen.

## The container runtime

ForePass runs each tool with Docker, unless you choose Podman. The variable
`FOREPASS_CONTAINER_RUNTIME` chooses the runtime for the build scripts and for
each scan, such as `FOREPASS_CONTAINER_RUNTIME=podman`. When the variable is
not set, a scan reads the setting `container_runtime`, where a per-target file
wins over the global file. Each takes `"docker"` or `"podman"`, and any other
value stops the run. A value in a file is checked even when the variable wins.

When a setting has a variable, the variable wins over the files in the same way. Only some settings have a variable.

## The tenancy model

The section `[tenancy]` says how the target keeps the data of its tenants
apart. The tenant checks read it, such as the
[tenant check of vector searches](code-security-opengrep.md#the-tenant-check-of-vector-searches),
row T03-07. Without the section, these checks do not run.

| Key | Value |
|---|---|
| `model` | `column`, when each row or document names its tenant. `schema`, `database`, or `none` otherwise |
| `column` | For the model `column` only: the column or metadata key that names the tenant, such as `tenant_id` |
| `outlier_share` | The share of the searches in view that must filter on the column before the others count as outliers. A number from 0 up to 1. The default 0.5 needs more than half |

```toml
[tenancy]
model = "column"
column = "tenant_id"
```

## The architecture

The section `[architecture]` describes the target's design: its components,
its layers, and the dependencies that the design forbids. The checks of
category 7 read it. See [Architecture checks for Java](java-architecture.md).
Without components, these checks do not run, and the run's message counts the
package cycles.

| Key | Value |
|---|---|
| `components` | A list of tables, each with a `name` and the Java packages `java` that the component holds |
| `layers` | The names of the layered components, from the top layer down. A layer may use only the layer right below it |
| `layers_skip` | `true` lets a layer use any layer below it. The default is `false` |
| `forbidden` | A list of tables, each with `from`, a component, and `to`, the components that it may not use |

A Java package pattern names one package, such as `com.example.web`. Two dots
at the end, as in `com.example.web..`, take in each package below it too. A
class belongs to the component whose pattern is the most exact.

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

[[architecture.forbidden]]
from = "domain"
to = ["web", "service"]
```

## The output folder

A run writes its reports to `.forepass/history` inside the target by default.
The setting `output_folder` names another folder, relative to the target root.
It must stay inside the target, so a target's file can never make ForePass
write elsewhere. The option `--out <PATH>` of `forepass code` names any folder,
and it wins over the setting. A run leaves an output folder inside the target
out of the scan, so a run never scans the reports of an earlier one.

```toml
output_folder = "reports/forepass"
```

A ceiling tightens by going down, so the lowest value wins. A floor tightens by
going up, so the highest value wins. The budget defaults to 2.50 United States
dollars. The minimum tool age defaults to seven days.

## Levels of maintainability and performance findings

A finding in the maintainability category (6) or the performance and resource
category (8) is a note by default, so it never fails a run. A rule pack can
mark such a rule as an error, such as a deprecated call in the Go pack. The
setting `note_categories` names the categories whose findings are notes:

```toml
# Performance findings keep the level of their rule. Maintainability findings stay notes.
note_categories = [6]
```

A category omitted from the list keeps the level that the tool or its rule
sets. A rule of severity `ERROR` then fails the run when its finding is new. A
rule of severity `WARNING` stays a warning, which does not fail a run.

- The default is `[6, 8]`. An empty list, `[]`, keeps the tool's level for both.
- The list accepts only 6 and 8. Any other category is refused, so no setting
  can quiet a security finding.
- The setting applies to the Opengrep and .NET runners, which report findings in these categories. It also applies to KICS, which reports Compose resource limits in category 8.

The settings `template_files`, `template_tags`, `template_filters`, and
`template_tests` describe your templates. `template_files` gives the engine of
a template whose extension names none, such as a Flask template in
`templates/*.html`. The other three list the tags, filters, and Jinja tests
that your application adds, so the template checks accept them. See
[Jinja templates](templates-jinja.md) and
[Nunjucks, Handlebars, and EJS templates](templates-nunjucks-handlebars-ejs.md).

```toml
template_files = [{ glob = "templates/**/*.html", engine = "jinja" }]
template_tags = ["image"]
template_filters = ["readableDate"]
```

The setting `message_format_files` names the properties files that your
application formats with `java.text.MessageFormat`, besides the message bundles
of Keycloak themes. The setting `keycloak_themes` names the Keycloak themes
that come from another jar. See [Java properties files](java-properties.md).

```toml
message_format_files = ["src/main/resources/i18n/*.properties"]
keycloak_themes = ["vendor.v2"]
```

The setting `freemarker_sanitizers` names the FreeMarker functions of your
application whose result may pass to `?no_esc`, besides Keycloak's
`kcSanitize`. See [FreeMarker templates](freemarker.md).

```toml
freemarker_sanitizers = ["sanitizeHtml"]
```

The setting `freemarker_output_format` names the output format of your
application, for the FreeMarker parse of a `.ftl` file outside a Keycloak
theme. Its default, `"auto"`, tries FreeMarker's default format and then HTML.
See [FreeMarker templates](freemarker.md#the-output-format).

```toml
freemarker_output_format = "HTML"
```

The five Velocity settings describe your Velocity templates. See
[Velocity templates](velocity.md).

- `velocity_macros` names the macros and directives that come from outside
  the target.
- `velocity_escapers` names your own escaping methods, besides `$esc.html`
  and `$esc.xml`.
- `velocity_html_templates` names the templates that write HTML, and enables
  the rule for unescaped references. It is empty by default, so the rule is
  off.
- `velocity_block_directives` names the directives with a body and an `#end`
  that the target's Java code does not define. The Velocity parse needs them.
- `velocity_substituted_templates` names the templates that a deployment tool
  fills in before Velocity reads them. A syntax error in one of them is a
  note. It is empty by default.

```toml
velocity_macros = ["springMessage"]
velocity_escapers = ["html.escape"]
velocity_html_templates = ["src/main/resources/templates/**/*.vm"]
velocity_block_directives = ["traverse"]
velocity_substituted_templates = ["mapping-templates/**/*.vtl"]
```

The setting `template_accessibility` controls the accessibility checks of the
FreeMarker and Velocity template checks. The default, true, runs them. The
value false skips them, and the report says so. See
[Accessibility of templates](template-accessibility.md).

```toml
template_accessibility = false
```

The setting `pmd_extra_rules` adds PMD Java rules to the 63 that ForePass
runs by default. An entry is a PMD category, or a category and one of its
rules. See [PMD for Java](java-pmd.md).

```toml
pmd_extra_rules = ["performance", "bestpractices/SystemPrintln"]
```

Two settings tune PMD's `CloseResource` rule. See
[PMD for Java](java-pmd.md#unclosed-resources).

- `pmd_close_resource_types` names the types that the rule checks. The default
  is PMD's own: any `java.lang.AutoCloseable`, and the JDBC `Connection`,
  `Statement`, and `ResultSet`. A list replaces the default.
- `pmd_close_resource_allowed_methods` names more methods whose result
  something else owns and closes. The rule does not report the result of such
  a method. Each entry uses PMD's method pattern syntax.

```toml
pmd_close_resource_allowed_methods = ["org.example.Pool#borrow()", "org.example.Context#resource(_*)"]
```

In a pattern, `_` stands for one parameter of any type, and `_*` stands for
any parameters. A pattern can name one parameter type, but not two, because
PMD reads the list with commas between the entries.

Three settings change what SpotBugs reports. Each default is SpotBugs' own.
See [SpotBugs for Java](java-spotbugs.md#settings).

- `spotbugs_skip` omits SpotBugs categories or bug patterns, such as
  `"MALICIOUS_CODE"` or `"EI_EXPOSE_REP"`. The default omits nothing. A name
  that is neither fails the SpotBugs run.
- `spotbugs_threshold` is SpotBugs' confidence threshold: `"high"`,
  `"medium"`, or `"low"`. The default is `"medium"`.
- `spotbugs_effort` is SpotBugs' analysis effort: `"min"`, `"default"`, or
  `"max"`. The default is `"default"`.

```toml
spotbugs_skip = ["MALICIOUS_CODE", "CT_CONSTRUCTOR_THROW"]
spotbugs_threshold = "low"
```

Two settings change what the Error Prone pass reports. See
[Error Prone for Java](java-errorprone.md#settings) and
[NullAway for Java](java-nullaway.md).

- `errorprone_skip` omits Error Prone checks, such as `"InvalidBlockTag"`.
  The value `"NullAway"` disables NullAway, and `"deprecation"` omits javac's
  deprecation warnings. A name that is none of these fails the Error Prone run.
- `nullaway_annotated_packages` names the Java packages that NullAway checks,
  with their subpackages. By default ForePass chooses them from the nullness
  annotations of the code. An empty list is not allowed.

- `errorprone_suppressions` says where the suppression comment check counts
  a `@SuppressWarnings` value that only the Error Prone pass honors, such as
  `"ReferenceEquality"` or `"deprecation"`. The default, `"honored"`, counts it
  in the main code of the modules that the Java build compiled, which the pass
  reads. `"everywhere"` counts it in every Java file, tests included.

```toml
errorprone_skip = ["InvalidBlockTag", "deprecation"]
nullaway_annotated_packages = ["org.example"]
errorprone_suppressions = "everywhere"
```

`dependency_check_level` sets the level of a Dependency-Check finding. The
default, `"kev"`, makes a finding an error only when the CISA catalog lists its
CVE as exploited. `"score"` also makes a CVSS score of 7.0 or more an error. See
[Dependencies with Dependency-Check](dependencies-dependency-check.md).

Two settings control Infer. See [Infer for Java](java-infer.md#settings).

- `infer` controls Infer's pass over the Java build. The default, true, runs
  it. The value false skips it, and the report says so.
- `infer_skip` omits Infer issue types, such as `"THREAD_SAFETY_VIOLATION"`.
  A name that is not an Infer issue type fails the Infer run.

```toml
infer = false
infer_skip = ["NULLPTR_DEREFERENCE"]
```

Two settings control the JaCoCo import. See
[JaCoCo coverage import](java-jacoco.md).

- `coverage_minimum` sets a line coverage limit in percent. A module whose
  JaCoCo report is below it is a finding. With no limit, the import reports
  each module's coverage in its note and gives no finding.
- `jacoco_reports` names more JaCoCo XML reports, relative to the target root.

```toml
coverage_minimum = 80
jacoco_reports = ["coverage/jacoco.xml"]
```

Six settings control PIT in `forepass mutate`. See
[Mutation testing with PIT](java-pit.md).

- `pit_no_coverage = false` drops the findings for lines that no test runs.
- `pit_other_languages = true` mutates Kotlin and Scala classes too. By
  default, PIT mutates the classes of Java files only.
- `pit_threads` sets PIT's test threads. The default is half the host's
  processors.
- `pit_timeout_minutes` limits PIT on each module. The default is 240.
- `mutate_modules` and `mutate_classes` give the default slice of a run. The
  options `--module` and `--classes` replace them for one run.

```toml
pit_threads = 4
mutate_modules = ["core"]
mutate_classes = ["org.example.parser.*"]
```

Five settings control Jazzer in `forepass fuzz`. See
[Fuzz testing with Jazzer](java-jazzer.md).

- `fuzz_minutes` sets the fuzzing time of each fuzz test. The default is 5.
- `fuzz_input_seconds` limits one input. An input that runs longer is a
  timeout finding. The default is 25, as OSS-Fuzz uses.
- `fuzz_memory_mb` limits the memory of a fuzz test. The default is 2560, as
  OSS-Fuzz uses.
- `fuzz_modules` and `fuzz_classes` give the default slice of a run. The
  options `--module` and `--classes` replace them for one run.

```toml
fuzz_minutes = 15
fuzz_classes = ["org.example.parser.*"]
```

The setting `maven_test_fixtures` makes the Maven build check read the Maven
files in `src/test` and `src/it`. Maven's standard layout keeps test fixtures
there, so the default, false, skips them. Set it when a build runs those
projects, such as the integration tests of `maven-invoker-plugin`. See
[Maven build files](maven-build.md).

```toml
maven_test_fixtures = true
```

The setting `dependabot_test_fixtures` makes the Dependabot coverage check report the manifests in test fixture folders. Examples are `fixtures`, `testdata`, `snippets`, and the test source sets of Maven and Gradle. The default,
false, omits them. See
[Dependabot coverage](dependabot-coverage.md).

```toml
dependabot_test_fixtures = true
```

The setting `dependabot_thin_coverage` sets how the Dependabot coverage check reports a thinly watched ecosystem. Its entries watch under a quarter of its folders, and at least 20 folders are unwatched. The default, `"note"`, reports one note for it.
`"each"` reports a warning for each unwatched folder. Any other value stops
the run. See [Dependabot coverage](dependabot-coverage.md#thinly-watched-ecosystems).

```toml
dependabot_thin_coverage = "each"
```

The Java build settings choose how ForePass compiles your Java code for the
tools that read class files. See [The Java build](java-build.md).

- `java_build_command` and `java_build_image` run your own build command in
  your own image, with no network. They are permissions, so only the
  per-target file sets them.
- `java_build_classpath` names the file where that command writes each
  module's classpath. The default is `forepass-classpath.txt`.
- `java_build_profiles` names the Maven profiles that ForePass's own build
  activates. When it is not set, the build activates each profile that adds
  modules.
- `java_build_maven_config` is `"keep"`, the default, or `"drop"`. The value
  `"drop"` removes `.mvn/maven.config`, `.mvn/jvm.config`, and
  `.mvn/extensions.xml` from the copy that ForePass's own build compiles. Any
  other value stops the run.
- `java_build_skip_plugins` is false by default. When it is true, ForePass's
  own build skips the plugins that change no class file, such as Spotless and
  Checkstyle.
- `java_build_gradle_version` names the Gradle release that ForePass's own
  Gradle build runs, such as `"8.14.9"`. When it is not set, the build runs
  the release that the project's Gradle wrapper names. A value that is not a
  final release number stops the run.

```toml
java_build_image = "my-build:21"
java_build_command = "mvn -o -B compile"
java_build_classpath = "classpath.txt"
java_build_profiles = ["extension"]
java_build_maven_config = "drop"
java_build_skip_plugins = true
java_build_gradle_version = "8.14.9"
```

The setting `trufflehog_word_filter` decides whether ForePass keeps an
unverified TruffleHog finding whose secret holds a word of TruffleHog's word
lists. `"keep"`, the default, reports it. `"drop"` lets TruffleHog drop it.
See [Secrets scanning with TruffleHog](secrets-trufflehog.md).

Each rule of each tool runs, as a compiler runs with its warnings on. Two
settings decide what the report shows of two kinds of rule. So far, the .NET
analyzers read them.

- `hidden_rules` decides whether ForePass reports a rule whose authors made it
  Hidden, an editor's hint that a build never shows. `"report"`, the default,
  reports its findings as notes. `"drop"` omits them from the report.
- `taste_rules` decides whether ForePass reports a style or naming rule.
  `"drop"`, the default, omits its findings from the report. `"report"`
  reports them.

See [What it reports](code-security-dotnet.md#what-it-reports).

The setting `dotnet_generated_code` decides whether the .NET analyzers check
code that a marker calls generated, such as an `<auto-generated>` comment.
`"check"`, the default, checks it. `"skip"` lets Security Code Scan and
Roslynator skip it, and ForePass reports each marked file as a note. See
[Generated code](code-security-dotnet.md#generated-code).

The setting `dotnet_file_programs` lists the C# files that the .NET runner
also builds as file-based programs, as paths relative to the target. The runner
builds each file with a `#!` line or a `#:` directive on its own, so the list
needs only a program with neither. It is empty by default. Only the per-target
file may set it, since each path names a file of one target. A path that the
target lacks stops the runner. See
[File-based programs](code-security-dotnet.md#file-based-programs).

The setting `compose_hardening` sets the level of a KICS finding about an absent Compose setting, per decision D39. An example is a service with no health check. The default, `"advice"`, makes it a note. `"required"` keeps the
KICS severity, so a missing `cap_drop` fails a run. See
[Compose files with KICS](compose-kics.md).
- The per-target list replaces a global list.
- `run.json` records the list of each run.

## Suppression comments in the target

A target can silence a tool with a comment in its source, such as `# nosec`
or `#pragma warning disable`. The setting `inline_suppressions` decides which
comments ForePass honors:

| Mode | The tools' own comments | ForePass comments |
|---|---|---|
| `always`, the default | Honored, as each tool does | Honored |
| `forepass` | Ignored, so the finding comes back | Honored |
| `never` | Ignored | Ignored |

The order from loose to strict is `always`, `forepass`, `never`. A global
file sets the mode for each target that sets none, and a per-target file
replaces it. The option `--allow-inline-suppressions <MODE>` of `forepass code`
sets the mode for one run. The option can make the configured mode stricter,
never looser. `run.json` records the mode of each run.

```toml
inline_suppressions = "forepass"
```

### Each comment is a finding

In every mode, each suppression comment is a finding of rule
`forepass.suppression-comment`, in category 12. An agent can hide a defect
with a comment, so the report always shows it. A comment without a reason is a
warning. A comment with a reason is a note. Neither fails a run. The finding
names the marker and the place, and never the text of the comment.

ForePass reads every text file in the target for these comments. It skips the
default excluded folders, documents such as Markdown files, large files, and
binary files.

### The comment of each tool

| Tool | Marker | A reason is |
|---|---|---|
| Bandit | `# nosec`, with optional test identifiers such as `B602` | Any words after the test identifiers |
| Ruff | `# noqa`, `# ruff: noqa`, `# flake8: noqa`, `# ruff: ignore[...]`, and `# ruff: disable[...]`, with optional rule codes such as `F632` | Any words after the rule codes |
| ShellCheck | `# shellcheck disable=...`, with check codes such as `SC2086`, or `all`. It also works inside a `run:` step of a GitHub Actions workflow, which actionlint checks | The text after a second `#` |
| hadolint | `# hadolint ignore=...`, `# hadolint stage ignore=...`, and `# hadolint global ignore=...`, with rule codes such as `DL3008` | The text after a second `#` |
| SQLFluff | `-- noqa`, `-- noqa: AM09`, `-- noqa: disable=...`, and each `-- sqlfluff:` directive but `dialect`, such as `-- sqlfluff:exclude_rules:AM09` | None. SQLFluff does not apply a `noqa` with words after its rules |
| dclint | `# dclint disable`, `# dclint disable-file`, and `# dclint disable-line`, with optional rule names | None. dclint reads each word after the comment as a rule name |
| KICS | `# kics-scan ignore`, `# kics-scan ignore-line`, `# kics-scan ignore-block`, `# kics-scan disable=<id>`, and `# kics-scan enable=<id>` | None. KICS reads only the command |
| djLint | `djlint:off` in a template, HTML, or Handlebars comment, with optional rule codes such as `T038` | None. djLint reads only the rule codes |
| plpgsql_check | `@plpgsql_check_options:` in a function's comment, and a pragma that disables a check, such as `plpgsql_check_pragma('disable:check')` | None for the comment options. For a pragma, the text after `--` on its line |
| Opengrep | `nosem`, `nosemgrep`, `noopengrep`, with an optional `: <RULE>` | The text after `--`. Without a rule list, any words |
| ESLint | `eslint-disable`, `eslint-disable-line`, `eslint-disable-next-line`, and a rule comment such as `/* eslint rule: "off" */` | The text after `--`, as ESLint defines it |
| TruffleHog | `trufflehog:ignore` | Any words after the marker |
| gitleaks | `gitleaks:allow` | Any words after the marker |
| detect-secrets | `pragma: allowlist secret` and `pragma: allowlist nextline secret` | Any words after the marker |
| .NET | `#pragma warning disable` | A trailing `//` comment |
| .NET | `[SuppressMessage(...)]` | A `Justification` that is not empty |
| PMD | `NOPMD` in a `//` or `/*` comment, in a `.java` file | Any words after the marker |
| Java, for PMD, and javac for some values | `@SuppressWarnings` with `"PMD"`, `"PMD.<rule>"`, `"all"`, `"unused"`, `"serial"`, or `"fallthrough"`, in a `.java` file | A trailing `//` comment |
| SpotBugs | `@SuppressFBWarnings`, and SpotBugs' old `edu.umd.cs.findbugs.annotations.SuppressWarnings`, in a `.java` file | A `justification` that is not empty |
| Infer | `@infer-ignore` and `@infer-ignore-every`, with issue types, in a `.java` file | None. Infer reads each word after the marker as an issue type |
| Infer | An annotation whose name ends in `SuppressLint`, with an Infer issue type, in a `.java` file | A trailing `//` comment |
| PIT | `@DoNotMutate` and `@CoverageIgnore`, in any package, in a `.java` file | None. The annotations take no reason |

ESLint, ShellCheck, hadolint, .NET, and PMD's `NOPMD` comment define a place for a reason. For a Java annotation, ForePass reads a trailing `//` comment, as for a .NET pragma. The other tools have
none, so ForePass counts any further words in the same comment as a reason.

### The ForePass comment

A ForePass comment names one rule and gives a reason:

```python
# forepass:ignore forepass.python.dangerous-eval -- the text is a fixed constant
return eval(text)
```

Write it in the comment syntax of the language, at the end of the line or on
the line above. It drops the finding of that rule on its own line and on the
line below. It also drops the findings of the rule's twins there, as a
suppression does. A comment without a reason drops nothing.

XML does not allow `--` inside a comment. So in an XML file, such as a
`pom.xml`, a `.csproj`, or a `.config` file, the words after the rule are the
reason:

```xml
<!-- forepass:ignore java-services.keycloak-not-provided the module shades this on purpose -->
<scope>compile</scope>
```

ForePass treats a file as XML by its suffix. The suffixes are `.xml`, `.pom`, `.csproj`, `.fsproj`, `.vbproj`, `.props`, `.targets`, and `.config`. They are also `.resx`, `.xaml`, `.nuspec`, `.xsd`, `.xsl`, `.xslt`, `.svg`, and `.wsdl`. No comment can hide a
suppression comment finding. `summary.md` names each finding that a ForePass
comment removed.

### What each tool can do in the strict modes

ForePass can make each tool that it runs ignore its own comments, with four
exceptions. They are a plpgsql_check pragma, a SpotBugs annotation, a NullAway
annotation, and an Infer annotation, as the limits below describe:

| Tool | How ForePass ignores its comments |
|---|---|
| Bandit | `--ignore-nosec` |
| Ruff | `--ignore-noqa`, which covers each Ruff comment form |
| ShellCheck | It has no option, so ForePass scans a copy of the scripts with each `disable=` removed |
| actionlint | It has no comment of its own. For a ShellCheck directive in a `run:` step, ForePass mounts a copy of the workflow with each `disable=` removed |
| hadolint | `--disable-ignore-pragma` |
| SQLFluff | `--disable-noqa`, and each `-- sqlfluff:` directive but `dialect` is removed from the scanned copy |
| dclint | It has no option, so ForePass scans a copy of the Compose files with each `# dclint disable` comment removed |
| KICS | It has no option, so ForePass scans a copy of the Compose files with each `# kics-scan` comment removed |
| djLint | It has no option, so the ForePass wrapper reads each template with each `djlint:off` and `djlint:on` disabled |
| plpgsql_check | `use_incomment_options => false` disables the comment options. A pragma still applies |
| Opengrep | `--disable-nosem` |
| ESLint | `--no-inline-config` |
| TruffleHog | `--no-ignore-tag` |
| gitleaks | `--ignore-gitleaks-allow` |
| detect-secrets | The allowlist filter is disabled |
| .NET | The compiler marks a suppressed result in its log, and ForePass keeps it |
| PMD | PMD lists each suppressed violation in its report, and ForePass keeps it |
| SpotBugs | None. SpotBugs reads its annotation from the class file, and its own ordering rules keep that check enabled |
| Error Prone | `-XepIgnoreSuppressionAnnotations`, which also covers javac's deprecation warnings in the pass |
| NullAway | None. NullAway checks its own `@SuppressWarnings` names before it reports |
| Infer | Infer marks an issue that an `@infer-ignore` comment hides, and ForePass keeps it. Infer drops an issue under an annotation before its report, with no option |
| PIT | `--features=+FANN(annotation[Generated])`, so PIT mutates code with `@DoNotMutate` or `@CoverageIgnore` and still skips `@Generated` code |

Five limits apply. A ForePass comment covers only its own line and the line
below, so it cannot cover a block. And plpgsql_check reads a pragma, such as
`PERFORM plpgsql_check_pragma('disable:check');`, as a statement of the
function, so no mode disables it. Each such pragma is still a suppression
comment finding.

SpotBugs honors `@SuppressFBWarnings` in every mode, as
[SpotBugs for Java](java-spotbugs.md#comments) explains, and each annotation is
still a finding. NullAway honors `@SuppressWarnings("NullAway")` in every mode,
as [NullAway for Java](java-nullaway.md#comments) explains. Infer honors
`@SuppressLint` and annotations named after an issue type in every mode, as
[Infer for Java](java-infer.md#comments) explains.

### Ignore files of each tool

Some tools read an ignore file from the target:

- `.gitleaksignore` for gitleaks
- `.semgrepignore` for Opengrep
- `.bandit` for Bandit
- `.eslintignore` for ESLint
- `.secrets.baseline` for detect-secrets
- `.sqlfluffignore` for SQLFluff
- an XML filter file for SpotBugs, whose root is `<FindBugsFilter>`, by any name

Such a file only hides
findings, with no trace in the code. ForePass applies none of them, in every
mode. Each such file is a note of rule `forepass.suppression-file`, in
category 12, so you can move its entries. To keep a finding out of the
failures, add it to the [accepted-risk register](accepted-risks.md). To exclude a
path, use a `.forepassignore` file, `exclude_patterns`, `exclude_paths`, or
`.gitignore`, as [the scan scope](#the-scan-scope) describes.

### Settings files of each tool

A tool's settings file can hold three kinds of setting. Some describe your
code, such as its Python version. Some add checks, such as the registries an
image may come from. And some hide findings, such as a list of ignored rules.

ForePass applies the first two kinds and drops the third, in every mode. A
settings file that holds a setting that hides findings is a note of rule
`forepass.suppression-file`, which names what ForePass applied and what it
dropped. A file that does not parse is a note too, and ForePass applies none
of it. ForePass reads YAML and TOML as data only, and never runs code from the
target.

| Tool | File | ForePass applies | ForePass drops |
|---|---|---|---|
| hadolint | `.hadolint.yaml` or `.hadolint.yml` at the target root | `trustedRegistries`, `label-schema`, `strict-labels`, and `override.error` | `ignored`, `override.warning`, `override.info`, `override.style`, `failure-threshold`, and `no-fail` |
| actionlint | `.github/actionlint.yaml` or `.github/actionlint.yml` in each project | `self-hosted-runner.labels` and `config-variables` | The `ignore` patterns under `paths` |
| ShellCheck | `.shellcheckrc` or `shellcheckrc` in the folder of a script or above it | `shell`, `source-path`, `external-sources`, `enable`, and `extended-analysis=full` | `disable`, and `extended-analysis` set to any other value |
| Ruff | `pyproject.toml`, `ruff.toml`, or `.ruff.toml` in each folder | `target-version`, or the lower bound of `requires-python` | `ignore`, `extend-ignore`, `per-file-ignores`, `extend-per-file-ignores`, `exclude`, and `extend-exclude`, at the top level or under `[lint]` |
| gitleaks | `.gitleaks.toml` at the target root | Each `[[rules]]` entry, as an added rule named `target-<id>` | Each allowlist, `extend.disabledRules`, and `extend.useDefault = false` |
| dclint | The first of `package.json` with a `dclint` key, `.dclintrc`, `.dclintrc.json`, `.dclintrc.yaml`, `.dclintrc.yml`, or the same names under `.config/` without the dot, at the target root | A rule enabled, with the options that dclint 3.1.0 accepts for it. A higher level. More `prohibitedTags`, which ForePass adds to the default tags | A rule disabled or lowered, a `prohibitedTags` list without a default tag, `exclude`, and `quiet`. |
| djLint | `[tool.djlint]` in `pyproject.toml`, `djlint.toml`, `.djlint.toml`, or `.djlintrc`, in the folder of a template or a folder above it, and `.djlint_rules.yaml` | `custom_blocks`, `custom_html`, and each custom rule that is a pattern | `ignore`, `per-file-ignores`, `exclude`, `extend_exclude`, `require_pragma`, `ignore_blocks`, and `use_gitignore`. Also each custom rule with a `python_module`, which would run target code |
| Infer | `.inferconfig` at the target root, unless the setting `infer = false` skips Infer | A checker set to `true`, `enable-issue-type`, and the taint options `pulse-taint-sources`, `pulse-taint-sinks`, `pulse-taint-propagators`, and `pulse-taint-policies` | Every other option, such as a checker set to `false`, `disable-issue-type`, a path list, `pulse-taint-sanitizers`, and `pulse-taint-config` |
| osv-scanner | `osv-scanner.toml` in the folder of each dependency file | `GoVersionOverride` and `ScanGoModVersion` | `IgnoredVulns` and `PackageOverrides` |
| Dependency-Check | A hints file, an XML file of any name with the hints namespace | Each `add` entry | Each `remove` entry. A suppression file, which only hides findings, is not applied at all |
| SQLFluff | `.sqlfluff`, `setup.cfg`, `tox.ini`, `pep8.ini`, or `pyproject.toml` in each folder | `dialect`, and the `placeholder` templater with a known `param_style`, from the target root only | `rules`, `exclude_rules`, and `ignore`. Also the `jinja` and `python` templaters, which run template code, and `param_regex` |

ForePass also drops each setting of a file that this table does not name. An example is an output format, which ForePass sets for itself. ForePass also
drops a value that would make the tool reject the whole file, such as a
hadolint label type that hadolint does not know.

A check that a setting enables shows only when its level is warning or error,
as for every ShellCheck and hadolint finding. For example, hadolint reports a
missing label, DL3049, and an extra label, DL3050, at the level "info". So
`label-schema` and `strict-labels` show those only when `override.error` lists
them. A label in the wrong format, DL3058, is a warning, so it shows.

hadolint, gitleaks, and dclint read their settings file only at the folder where they run, which is the target root. KICS reads `kics.config` only in the folder that it scans. Such a file below the root is a note that says
ForePass applies none of it. A dclint settings file in JavaScript or
TypeScript, such as `dclint.config.js`, is a note too, because applying it
means running the target's code.

Four tools have a settings file that ForePass cannot apply this way:

- ESLint reads `eslint.config.js`, which is JavaScript. Reading it means
  running the target's code, so ForePass uses its own config alone.
- KICS reads `kics.config`, whose settings either hide results, such as
  `exclude-queries`, or set the output, which ForePass sets for itself. So
  ForePass applies none of it, and a file that holds a hiding setting is a
  note. ForePass scans a copy that holds only Compose files, so KICS never
  reads the file.
- Bandit reads its YAML settings only when a run names the file, and
  `.bandit` holds only scope and skipped tests. ForePass passes its own.
- .NET reads `.editorconfig`, `.globalconfig`, and the `NoWarn` list of a
  project as part of the build, so they apply. Each rule that one of them
  disables is a note, as [.NET analyzers](code-security-dotnet.md) describes.

## The scan scope

A run skips the default exclusions, such as `node_modules/`, `.git/`, and
build output. A `.forepassignore` file and three settings change what else it
skips.

### The .forepassignore file

A `.forepassignore` file lists the paths that ForePass omits. It takes the
syntax of `.gitignore`, and it works the same way:

- Put a file at the target root, or in any folder. A pattern in a folder's
  file is relative to that folder.
- A pattern that starts with `/` matches from that folder only. A pattern
  that ends with `/` matches a folder only.
- `*`, `?`, `[a-z]`, and `**` match as they do in `.gitignore`.
- A pattern that starts with `!` includes a path again that an earlier pattern
  omits.
- A line that starts with `#` is a comment.

Unlike `.gitignore`, a `.forepassignore` pattern also omits a file that
git tracks. For example, this file omits a copied library and generated
code, but keeps one generated file:

```gitignore
# A shared library that its own repository checks.
/instructions/
# Generated code.
*.generated.ts
!src/api/client.generated.ts
```

The setting `exclude_patterns` takes the same patterns, relative to the target
root. Use it when you cannot add a file to the target, such as in a global
configuration file:

```toml
exclude_patterns = ["*.generated.ts", "/third_party/"]
```

A per-folder `forepass.toml` cannot set `exclude_patterns`. Put a
`.forepassignore` file in that folder instead.

A tool's own ignore file, such as `.semgrepignore`, hides findings with no
trace, so ForePass applies none of them. A `.forepassignore` file is different:
it is your statement to ForePass, and every report shows its effect.
`summary.md` and `run.json` name each `.forepassignore` file, count the
patterns of `exclude_patterns`, and count the paths that the patterns omit. A pull request that adds a pattern shows the change in review.

git matches the patterns, so the syntax is exactly that of `.gitignore`.
ForePass runs git in the same offline container as the check of the ignored
files below. When git cannot run, the run scans the paths that the patterns
name, and `summary.md` says why. The setting `scan_ignored_files` does not
disable the patterns.

### Path prefixes and ignored files

`exclude_paths` lists path prefixes, relative to the target root. Each entry is
a folder or a file, such as `"generated/"` or `"src/legacy.py"`. An entry
covers that path and everything under it, never a sibling: `generated/` does
not cover `generated2/` or `src/generated/`. ForePass refuses an entry that
starts with `/`, holds `..`, or is a glob such as `*.py`.

By default, a run also skips each file that the target's `.gitignore` files exclude. A file that git ignores is not part of the code that you ship. A
file that git tracks is never skipped, even when a pattern matches it. A
target that is not a git repository has its `.gitignore` files read alone.

To scan the ignored files too, such as a `.env` file that may hold a real
secret, set `scan_ignored_files`:

```toml
scan_ignored_files = true
```

ForePass applies the scope to every runner. Each tool that scans in a container sees an empty folder in place of each excluded folder. It sees an empty file in place of each excluded file. The code track drops any finding that a tool still reports in an excluded path.

The .NET runner builds a full copy of the target, because a build can need an ignored file. The track drops its findings in excluded paths. `summary.md` and `run.json` record
the scope and how many findings it omitted.

git decides which files are ignored. ForePass runs git in the pinned gitleaks image, offline, with the target mounted read-only. So a command that the target's git config names never runs on your machine. In a linked worktree,
ForePass also mounts the worktree's git folder read-only. When git cannot run,
the run scans the ignored files and `summary.md` says why.

### A slice of the target

A large target can be checked one slice at a time. A slice is a set of folders
and files, relative to the target root. Name them with the option `--path`, once
for each:

```bash
forepass code ./my-app --path services/billing --path libs/money
```

Or set them in the setting `paths`, which the option replaces for one run:

```toml
paths = ["services/billing", "libs/money"]
```

When the setting names a slice, `--path .` checks the whole target.

Each path must exist in the target and be in the scan scope. ForePass refuses
a path that starts with `/`, holds `..`, or is a glob. Only `forepass code`
reads the setting. `forepass mutate` and `forepass fuzz` take a slice of
modules and classes instead.

A slice runs every tool, and each reads only the slice:

- Each tool that scans in a container sees an empty folder or file in place
  of each path beside the slice. A container can hide 256 paths at most. Past
  that, such as a folder with 300 packages beside the slice, the tools read the
  rest, and `summary.md` counts them. The run still drops their findings.
- Each check that walks the files reads only the files of the slice.
- A check that reads a file about the whole repository still reads it, such
  as `.github/dependabot.yml`. It checks only the slice against it.
- Each tool still reads its settings files in the folders above the slice, as
  in a run of the whole target. Ruff reads a root `pyproject.toml`, for example.
- The Java build compiles the whole target, because a module of the slice can
  need a module outside it. The Java tools then read each module that holds
  part of the slice, and they read that module whole. The .NET runner also
  builds a copy of the whole target.
- The code track drops each finding outside the slice. `summary.md` and
  `run.json` name the slice and count those findings.

ForePass checked this on a small target with Python, JavaScript, shell, a
Dockerfile, a workflow, and secrets. A run of one folder gave the same 18
findings in that folder as a run of the whole target.

An entry of the accepted-risk register names a fingerprint, not a path. So a
run of a slice lists an entry for a finding outside the slice as matching
nothing, and `summary.md` says why. A run of the whole target shows which
entries match nothing at all.

Each slice keeps its own runs, in `code/<SLICE>/` under the output folder. The
folder's name holds a short hash of the slice's paths. A run of a slice
compares only with the last run of the same slice. So it never reports a
finding of another slice as fixed. A run of the whole target keeps the output
folder itself, as before.

## Languages and file kinds

A code run detects the language and the kind of each file in its scope. It
reads only each file's name, its folders, and its first 8 KiB, and it follows
no link. It never opens a prose document, such as a Markdown file, a text
file, or `LICENSE`, so it knows each one by its name alone.

The kinds are vendored, dependency manifest, generated, document, test, build
file, and source. When two kinds fit, the first one in that list wins. A
vendored test is vendored, and a `README.md` in a test folder is a document.
A `yarn.lock` that says it is generated is a dependency manifest. Some
examples:

- A file under `vendor/` or `third_party/` is vendored.
- A file named `*.min.js` is generated. So is a file whose first lines say
  "Code generated" or "DO NOT EDIT", and a script with a line longer than
  1,000 characters.
- `test_app.py`, `app_test.go`, `AppTest.java`, `app.spec.ts`, and any file
  under `tests/` or a `.Tests` project folder are tests.
- `package-lock.json` and `requirements-dev.txt` are dependency manifests.
  `pom.xml` and a `.csproj` file are build files.

A file's suffix names its language. A file with no suffix gets its language
from its first line, such as `#!/usr/bin/env bash`. A shell script whose
first line names zsh is Zsh, since ShellCheck cannot check it. A file that no
rule names has no language, and the summary counts it by its suffix.
`Dockerfile`, `dockerfile`, `Containerfile.prod`, and `api.Dockerfile` are
Dockerfiles, as hadolint reads them.

`summary.md` shows the counts in "Languages and file kinds", and `run.json`
holds them in `files`. Neither lists a file's name.

When a detection is wrong, correct it with the setting `file_kinds` in
`forepass.toml`. Each entry has `paths`, a list of globs relative to the
target root, and a `language`, a `kind`, or both. A later entry wins over an
earlier one. For example:

```toml
[[file_kinds]]
paths = ["src/generated/**"]
kind = "generated"

[[file_kinds]]
paths = ["scripts/deploy"]
language = "Shell"
```

An entry that names a language or a kind that ForePass does not know stops
the run before any tool starts. The message lists the names it knows.

A correction changes how the reports name a file. It does not change which
files a tool reads, since each tool picks its files by their names and
contents. So `scripts/deploy` above stays unread by ShellCheck, unless its
first line names a shell. `not-tested.md` then lists it as an unread Shell
file.

## The network permission

The `network` setting is a table that maps a tool identifier to a mode. A tool
with one of its modes may open the network. Every other tool runs offline,
which is the default. Only the per-target file may set it.

Each tool takes only the modes below, and `"none"`, which keeps it offline as
your choice. Any other value stops the run before ForePass starts a command,
and the error names the tool and its modes. So `true`, `false`, `"false"`, and
`"off"` are all errors, and no value can open the network by mistake.

| Grant | Its modes |
|---|---|
| `baseline` | `"https"`, `"s3"`, or `"gcs"` |
| `dotnet` | `"restore"` or `"offline"` |
| `gradle` | `"resolve"` |
| `maven` | `"resolve"` |
| `nvd` | `"download"`, `"nvd-feeds"`, `"nvd-api"` |
| `osv` | `"download"` |
| `testcontainers` | `"pull"` |
| `trufflehog` | `"bridge"` |

The table takes eight names: `baseline`, `dotnet`, `gradle`, `maven`, `nvd`,
`osv`, `testcontainers`, and `trufflehog`. Any other name stops the run with an error, so a typo cannot
leave a tool offline with no word. In TOML, each line under the `[network]`
header belongs to the table. So put every other setting, such as
`fuzz_minutes`, above that header.

Most runners never need the network, because they read files. The .NET runner is
the exception. It restores the target's packages, which needs the network, so it
is off by default. Grant it like this.

```toml
[network]
dotnet = "restore"
```

With the permission, the .NET runner restores with the network once, then builds
the target offline with the network off. Without it, the .NET runner skips and
the report records why. The grant `dotnet = "offline"` lets the runner build
your code with the network off throughout. See
[Build with the network off](code-security-dotnet.md#build-with-the-network-off).

ForePass's own Java build works the same way. The grant `maven = "resolve"`
lets it download a Maven project's dependencies, then it compiles a copy with
the network off. See [The Java build](java-build.md).

```toml
[network]
maven = "resolve"
```

The grant `gradle = "resolve"` does the same for a Gradle build. It reaches
further, because Gradle runs your settings and build scripts with the network,
to learn what to download. Its download of Gradle itself runs in a container
that holds no copy of your project. See
[ForePass's own Gradle build](java-build.md#forepasss-own-gradle-build).

```toml
[network]
gradle = "resolve"
```

The grant `baseline = "https"` lets a run read its baseline from an HTTPS
address, such as a pre-signed address of a findings file in a bucket. The run
reads only that address's host. The grant `baseline = "s3"` or `"gcs"` lets a
run read its baseline from a private bucket, with the cloud's own tool. See
[Compare two runs](run-outputs.md#compare-two-runs).

```toml
[network]
baseline = "https"
```

osv-scanner needs the OSV database. The grant `osv = "download"` lets it
download the database of each ecosystem that the target uses. Its container
with the network sees only seed files that ForePass writes, and never the
target. Then it scans with the network off. See
[Dependencies with osv-scanner](dependencies-osv-scanner.md).

```toml
[network]
osv = "download"
```

Dependency-Check needs the NVD data. The grant `nvd = "download"` lets it
download the data from the Dependency-Check project's mirror. The value
`nvd-feeds` chooses the NVD's own feeds, and `nvd-api` chooses the NVD API,
with a key in the environment variable `NVD_API_KEY`. Its container with the
network gets no file of the target. See
[Dependencies with Dependency-Check](dependencies-dependency-check.md).

```toml
[network]
nvd = "download"
```

The grant `testcontainers = "pull"` lets ForePass's test VM download the
images that your tests name, such as `postgres:16`. It works with the setting
`test_vm = true`. The images come through read-only mirrors of Docker Hub,
GitHub's registry, and Quay, and the tests themselves get no network. See
[The test VM](test-vm.md).

```toml
test_vm = true

[network]
testcontainers = "pull"
```

## Checks that wait for a setting

Some checks need a setting that your `forepass.toml` may not have. For example,
osv-scanner needs the `osv` grant, and plpgsql_check needs the order of your
schema files. When such a check has something to read, it waits for that
setting, and the run exits with status 4. So a run that left checks off is never
read as clean. `not-tested.md` lists each such check under "Checks that wait for
a setting", with the setting that it needs.

The setting `unconfigured_checks` decides this exit status. It takes two values.

| Value | What a run does |
|---|---|
| `"exit-4"` | The default. A check that waits for a setting gives exit status 4 |
| `"exit-0"` | The run lists such checks in its reports and exits with status 0 |

To leave one check off and keep the strict default, write your choice down.
ForePass reads a written choice as yours, so that check no longer waits.
`not-tested.md` lists it under "Checks that your settings disable".

| Check | The setting that disables it |
|---|---|
| A tool that needs a grant | Its grant set to `"none"`, such as `osv = "none"` |
| Infer | `infer = false` |
| plpgsql_check | `plpgsql_check = false` |
| The Java build, and each tool that reads class files | `java_build = false` |

```toml
unconfigured_checks = "exit-4"

[network]
osv = "none"
```

The setting does not change `forepass mutate` or `forepass fuzz`. Each of those
commands names the one check that you asked for, so a skip gives status 3.

## Examples

A per-target file grants a permission and sets the output folder.

```toml
output_folder = ".forepass/history"

[profiles]
production = ["read-only"]
staging = ["read-only", "read-write"]
```

A global file sets a default budget for each target on a machine that sets
none, and it requires more days for the seven-day rule. It may not grant a
profile.

```toml
budget = 1.0
min_tool_age_days = 14
```

A per-folder file adds an exclusion and a suppression. It narrows the scope for
that folder only, so in `apps/web/forepass.toml` these paths mean
`apps/web/generated` and `apps/web/legacy`.

```toml
exclude_paths = ["generated/"]

[[suppressions]]
rule = "example-noisy-rule"
tool = "example-tool"
paths = ["legacy/"]
```
