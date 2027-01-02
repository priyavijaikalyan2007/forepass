<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 57dab66c-ebe6-4575-b810-48730564a07a
Created: 2026
-->

<!-- AGENT: User-visible changes to ForePass, newest date first. -->

# Changelog

## 2027-01-02

### Added

- Each rule of each .NET analyzer runs, as a compiler runs with its warnings on, per decision D49 (#546). The image runs 558 rules where it ran 321. Each rule runs at the default severity that its authors gave it, and a Hidden rule runs as a note.
- Each C# compiler warning is reported, and the image runs each warning wave. A project that sets a lower `WarningLevel` gets a note.
- The settings `hidden_rules` and `taste_rules` decide whether the report shows Hidden rules and style and naming rules. By default, it shows Hidden rules as notes and omits style and naming rules.
- `scripts/refresh_dotnet_rules.py` writes `data/dotnet-rules.tsv` and the image's global config from the image, and an image test checks the list against the image.
- The C# corpus has a defective case and a clean case for each .NET rule that now runs (#546). New projects hold the rules that need a special build, such as an application, a code metrics file, the runtime's interop generators, or Visual Basic. `corpus/exemptions.toml` exempts CA2226, since no build that completes can hold its defect.
- The .NET runner builds each file-based program, a C# file that `dotnet run app.cs` runs with no project (#548). A file counts when it starts with a `#!` line or has a `#:` directive before its code. The setting `dotnet_file_programs` names a program with neither.

### Changed

- A .NET rule takes its category from its own analyzer's category, as PMD and SpotBugs rules do. Before, each SDK rule outside a short list was code security.
- The SDK's security rules that are Hidden by default, such as `CA5351`, are notes. Before, the security category ran each as a warning.
- Seven more groups of .NET rules merge at one line, such as `CA1507` and `RCS1015` for a name that `nameof` replaces (#546). A pair whose two rules take different categories stays apart.

### Fixed

- An Info rule that is off by default, which a configuration enables, counts as reported. Before, ForePass read it as Hidden.
- A rule that two analyzers describe, such as `SYSLIB1061` in a project that allows unsafe code, is read at the higher of its two levels. Before, the later description won, so ForePass noted an error rule as lowered by the project.
- The Visual Basic compiler's warnings are reported, each in the category of its C# counterpart (#551). Before, the report dropped each of them. A number in a Visual Basic `NoWarn` list now names a `BC` warning. A number in an F# project no longer gives a false note for a C# warning.
- A .NET analyzer that throws an exception gets a `dotnet.analyzer-failed` note that names it (#549). Before, ForePass dropped the compiler's `AD0001` result, so the analyzer's missing findings went unreported. The run now names such a project as not checked in full. So it does for a source generator that throws (`CS8784`, `CS8785`), and for an analyzer that the compiler cannot create (`CS8032`).
- A failed analyzer that your project adds, whose rules ForePass never reports, no longer leaves the project not checked in full (#550). Its note says that the scan lost no finding. `CS8034` and `CS9057` now leave a project not checked in full too, when the assembly is one of the image's own. A source generator that fails always does. The report no longer quotes the exception's message or stack trace from `CS8032`, `CS8034`, `CS8784`, or `CS8785`.

## 2027-01-01

### Added

- The C# corpus has a defective case and a clean case for each rule that the .NET image enables (#298). These are the SDK's CA rules, Security Code Scan, and Roslynator. It also covers the Opengrep rule for C#, the notes for hidden rules and generated code, and ForePass's suppression rules.
- Eight Roslynator rules are in the performance category, where Roslynator's authors filed them up to release 4.3.0, such as `RCS1077` (#544).
- Nineteen groups of .NET rules from different analyzers merge at one line (#298, #544). A suppression of one rule, such as `SCS0018`, covers only that rule, since no two rules have exactly one scope.
- `corpus/exemptions.toml` exempts four .NET rules that cannot fire in the image (#298). CA3075 and CA3077 register only for the .NET Framework. SCS0000 needs a setting that ForePass does not enable, and RCS1200 never fires on the .NET 10 SDK.

### Fixed

- The errors about the .NET rule table are shorter, so a summary line that holds one stays within 25 words (#540).

## 2026-12-31

### Added

- The reader of a .NET target's files finds the severity `silent`, rule sets, and global configs of any name (#541).
- When a .NET build fails, the message names the codes of its errors (#543). Before, it said that a .NET Framework target does not build on Linux, even for a plain compile error.
- After each .NET compile, the build records the inputs that the compiler received (#541). ForePass reads them, so a `NoWarn` from a property, a response file, or a low warning level gets a note.
- The setting `dotnet_generated_code` decides whether the .NET analyzers check code that a marker calls generated (#541). `"check"`, the default, checks it. `"skip"` lets Security Code Scan and Roslynator skip it, and the report names each marked file.
- The grant `dotnet = "offline"` lets the .NET runner build a target with the network off (#537). The image holds the analyzer packages, so a project with no packages of its own builds. The report names each project that needs packages from the network.
- `forepass tools corpus` runs the fixture corpus with the pinned tools (#301). A comment such as `ruleid: bandit:bandit.B602` or `ok: bandit:bandit.B602` marks a case on the next line. The report names each defective case with no finding, each clean case with one, and each finding that no case names. It also lists each enabled rule with no case, from an inventory of each tool's rules. `--set common` skips the cases of uncommon providers, for a shorter run. The corpus holds a first Python case so far.
- The Python corpus has a defective case and a clean case for each of Bandit's 75 tests (#300). No file of the repository may hold a character that turns text around. So a corpus run writes the Trojan Source case of B613 into its copy.
- The Python corpus has a defective case and a clean case for each of the 130 Ruff rules that ForePass selects (#300). Ruff 0.17.6 never reports F621, so `corpus/exemptions.toml` exempts it, with how it was tested. An exemption holds only while `tools.lock` pins its version.
- The Python corpus covers ForePass's own rules for a suppression comment and for a file that hides findings (#300). Where a comment sits on a line that its tool would flag, the corpus also proves that the tool honors it. An annotation `file-ruleid:` or `file-ok:` names a file itself, for a finding with no line.
- The Python corpus plants a secret and a near miss for each plugin of detect-secrets (#300). Each file also names the detectors of gitleaks and TruffleHog that report the same secret. Each value comes from a seeded generator when the run starts, so no commit holds one. In a file of planted secrets, a finding of a generic secret rule fails nothing, and the report counts it. A corpus run reads none of the user's settings, and refuses a corpus folder with a `forepass.toml`. detect-secrets 1.5.0 never reports a public IP address, so `corpus/exemptions.toml` exempts that plugin.
- The TypeScript corpus has a defective case and a clean case for each of the 65 rules that ForePass's ESLint config enables (#299). It also covers the Opengrep rule for JavaScript, the secret scanners, and ForePass's rules for a suppression comment and an ignore file. A corpus run writes the cases of the security plugin's two rules for hidden characters, since the repository refuses those characters.
- The marker of each secret scanner in the Python corpus sits on a planted GitHub token, in a generated file (#300). Only the marker's own scanner drops the token, the other two still report it, and ForePass reports the marker. The markers had stood on a plain value, so no scanner's result showed what each marker hides.
- The Python corpus plants a secret and a near miss for each of the 870 detector names of TruffleHog 3.100.1 (#300). Some detectors check a value in ways that their patterns do not show, such as a checksum. Each of those gets a recipe for its value, and its near miss fails one check of the detector's source. A detector that reports a value that is not in the text gets a file with the value on its first line. The table names a detector by the type of its results, so the Twilio API key detector counts as Twilio. A scan of the draws that reads fewer bytes than they hold runs again.
- ForePass keeps an unverified TruffleHog finding whose secret holds a word of TruffleHog's word lists, per decision D48 (#532). With no network, TruffleHog alone never reported a real Discord webhook URL, since the URL holds such words. The setting `trufflehog_word_filter` takes `keep`, the default, or `drop`. The fixture corpus scans its TruffleHog draws with the same flags, and 835 of the 871 detector names now hold.
- The Python corpus plants a secret and a near miss for 827 of the 871 detector names of TruffleHog 3.100.1 (#300). TruffleHog's binary cannot list its detectors, so `corpus/trufflehog-detectors.toml` lists them, with their keywords and patterns. `scripts/corpus_trufflehog_table.py` derives it from TruffleHog's source at the pinned tag. The table keeps TruffleHog's license, AGPL-3.0, and THIRD_PARTY_NOTICES.md names it. During each corpus run, the pinned binary scans the draws, and only a draw that it reports on its planted line alone holds. The report lists the other 44 names as rules with no case.
- The Python corpus plants a secret and a near miss for each of the 222 default rules of gitleaks 8.30.1 (#300). The run reads the rules from the pinned binary, so nothing of gitleaks is copied. A generator draws each value from the rule's pattern, and checks the whole file with the steps that gitleaks takes. The common set skips the rules of uncommon providers, and those rules are no gaps. A new annotation, `here-ruleid:`, names its own line.

### Fixed

- A target's build settings no longer hide .NET findings with no note (#541). `scan.rsp` passes the switches that run the analyzers as global properties, and `analyzers.targets` raises a `WarningLevel` below 4. Each project's log is compared with the log of the image's stub build. A rule that the target lowered or disabled gets a note, and a lowered finding keeps ForePass's level. A project with no log or no analyzers is named as not checked. The build always compiles, with `--no-incremental`.
- Two .NET projects with one name no longer share a SARIF log, which lost the first project's findings (#542). The image's `analyzers.targets` writes each log into a folder that names its project file, outside the copy of the target. The runner, the corpus inventory, and the image's stub build pass one response file, `scan.rsp`, with `-noAutoResponse`. A log that does not parse now leaves only its own project unchecked.
- The corpus inventory for .NET no longer counts a rule that is Hidden by default, which a build never reports (#540). The SARIF log writes Hidden as `note`, like Info, so the image now holds a table of each rule's default severity. The table drops 61 Roslynator rules and FadeOut descriptors.
- A .NET finding about the whole assembly, such as CA1824, now names the project file of its build log (#539). The converter used to drop each result with no location.
- The .NET runner now reports Security Code Scan's rules for Web.config files and .aspx pages, SCS0021 to SCS0024 and SCS0030 (#538). The build now passes those files to the analyzer, and ForePass reads each finding's file and line from its message.
- The merged view counts an `eval` call in JavaScript or TypeScript once when Opengrep and ESLint's security plugin both report it (#536). The plugin skips a call with a literal argument, so the rules are not twins, and a suppression of one leaves the other.
- The merged view counts an `eval` call, or a `subprocess` call with `shell=True`, once when Bandit and ForePass's Opengrep rule both report it (#535). The pairs are twins, so a suppression of either rule covers both. A `forepass:ignore` comment for B307 had left Opengrep's finding at the same call.
- When SQLFluff rejects a kept setting, its scan without the settings reads a new folder (#533). On macOS, a container can see a folder that the host deleted and made again at the same path as empty. The retry had reused its folder, so SQLFluff could check no file and report none. For the same reason, each corpus run copies the corpus to a folder with a new name.
- In report.html, the count of what a check did not read is a paragraph of its own (#294). It had made the last paragraph of a message 7 sentences long.
- Each report that ForePass writes follows the language rules, and a test lints example reports to keep it so (#294). The test builds runs of the code track, `forepass diff`, and `forepass tools check`. It checks `summary.md`, `agent-brief.md`, `diff.md`, `not-tested.md`, `report.html`, and `tools-check.md`. It also scans each string of the source for phrasal verbs, contractions, em dashes, and Latin abbreviations. The fixes replaced each phrasal verb with one word, such as "omitted", and split each long sentence.
- A long runner message in `not-tested.md` and `report.html` splits into paragraphs of six sentences or fewer (#294). So does each entry of `tools-check.md`. Each note of `diff.md` is a paragraph of its own. `tools-check.md` lists each host that it read, and counts each source's checks in a table. `report.html` counts the files that no check read in a table, by language.
- A message that names several items, such as the errors of three modules, writes each item as a full sentence (#294). A short list, such as PIT's changes, is a list with commas. Before, a semicolon joined the items. The test also checks each sentence of each message template for its length, and that no message joins items with a semicolon.
- Some finding messages of ForePass's own checks changed their wording (#294). These are PIT, the architecture check, Cloud Run, Dependabot coverage, Java properties and services, the Maven build, and the FreeMarker templates. Each finding keeps its fingerprint. The first comparison after this change shows each such finding as updated once, since its message changed.
- The Dependency-Check message names the version that `tools.lock` pins, and no longer a fixed version (#294).
- A test of the SpotBugs image named a class before its definition, in an annotation. Python 3.11 could not import that test. An image test now runs Ruff's Pyflakes rules over ForePass's code and tests, for Python 3.11 (#294).
- The language check finds a phrasal verb with its object between the two words (#294). The public docs had 12 such phrases, and each now uses one verb, such as "disable".

## 2026-12-30

### Added

- A baseline can live in a private S3 or GCS bucket, `s3://<bucket>/<path>` or `gs://<bucket>/<path>` (#528). ForePass reads it with the AWS or the Google Cloud command-line tool, in a pinned image, under the grant `baseline = "s3"` or `"gcs"`. It mounts `~/.aws` or `~/.config/gcloud` read-only, and passes the standard credential variables by name. `forepass tools check` now reads gcr.io.
- `run.json` and `tools-check.json` each have a JSON Schema in `src/tool/forepass/schemas` (#529). ForePass checks each file against its schema before it writes it, so a job that reads the file can rely on the schema.
- A baseline can live in a ref of the target's own repository, `git:<ref>:<path>`, or at an HTTPS address (#527). The setting `baseline_store` names it for each run, and `--baseline` still comes first. ForePass reads a ref with `git cat-file`, offline, and fetches no ref. An HTTPS address needs the grant `baseline = "https"`, and no output shows its query, which can hold a signature.
- A code run detects the language and the kind of each file in its scope, from the file system alone (#305). The kinds are vendored, dependency manifest, generated, document, test, build file, and source. `summary.md` shows the counts, and `run.json` holds them in `files`. The setting `file_kinds` corrects a wrong detection.
- `not-tested.md` names the categories, the languages, and the assets that a run did not examine (#517). It names each category that no check of the run can report, with the checks and languages of each category. It counts the files that no check read, by language. It names the planned commands for services, cloud accounts, and packages, and the race-detection limit. `report.html` and `run.json` carry the same facts.

### Fixed

- A command's output that is not UTF-8 no longer stops a run with a Python error (#526). Each byte that is not UTF-8 becomes U+FFFD. A file name with such a byte, which Linux allows, stopped the scope's git step before.
- ForePass reads a baseline, and each file that `forepass diff` compares, as untrusted SARIF (#525). A file fails if it is a link, too large, not UTF-8 JSON, nested deeper than 200 levels, or of the wrong shape. Such a file stops the run with an error that names it. A tool's SARIF log gets the same depth limit, so Python 3.11 and later versions refuse the same files. Before, a run entry that was not a table, or a file that was not UTF-8, stopped the run with a Python error.
- Each report and the terminal show the text of a tool or a target only as text (#524). Such text can no longer add a link, an image, HTML, a heading, or a table cell to a report. A control character, or one that hides text or turns it around, shows as `?`. A test checks that no file in the repository holds such a character. It found and fixed two: a byte-order mark typed into a Java check and 478 vertical tabs in a component list.
- The reports show each rule, path, and suppression value in a code span (#524). They stop the links that GitHub makes of a bare address, a `www.` name, or an email address. A line break or a tab in a message becomes a space, and no longer a `?`. An `@` after any character but a space is split, and `www.` after a mark such as `_` is escaped, since GitHub still linked both. `forepass diff` shows the names of its run folders as code spans. The terminal escapes each line that a command prints, such as the progress of `forepass init` and each path that a command wrote.
- One gate checks the results of each check before the normalizer reads them (#523). A result of the wrong shape fails that check alone, and the run exits with status 3. An error inside ForePass while a check runs fails that check too, with the type of the error and no other text. Before, such an error stopped the whole run.
- ForePass reads the SARIF logs of Opengrep and the .NET compiler as untrusted input (#522). A field of the wrong type, a value past a limit, or a path outside the target makes the check fail. The run then exits with status 3. Before, some shapes raised an error in Python, and an Opengrep log that only looked like SARIF counted as clean. A path such as `/etc/passwd` became the target path `etc/passwd`. The .NET runner reads only regular log files.
- A run no longer uses a self-built image that lags its folder under `containers/` (#520). Each `build.sh` labels its image with the folder's hash. A run compares that label before it starts a container, on the host or in the test VM. A stale image stops its check with a hint to build it again. On 29 December 2026, 18 images had run on their older base images, since #500 changed their Dockerfiles without a rebuild. `./test.sh scripts` checks its image in the same way.
- The Java build and Infer images pin each Ubuntu package that apt adds or changes, by exact version, in `apt.txt` (#519). The build fails when apt changes any other package. A network test checks each publish time on Launchpad. The user approved curl 8.5.0-2ubuntu10.18, a security fix of 28 December 2026, as an exception to the seven-day rule.
- The plpgsql_check build no longer upgrades the PostgreSQL server of the base image (#521). It fails and names the server version that the package needs. The images built before this change ran 17.12 on bases that held 17.11, and they were removed.
- The ESLint image now installs a `package-lock.json` with `npm ci --ignore-scripts`, so each of its 99 packages is pinned by SHA-512 and no package's script runs (#519). The lock takes only versions at least seven days old. The image built on 30 December 2026 had five packages that were newer, such as minimatch 11.0.30. The template-js image runs no package's script either.
- Each Python image now pins every package that it holds, by version and SHA-256 (#319). Its build fails on any file younger than seven days. The images install pip 26.3.1 first, which has `--uploaded-prior-to`, and keep pip's install report. The Bandit image had taken Pygments 2.21.1 at 6 days and 11 hours old. The pinned packages are now parts, so `forepass tools check` watches them. `./build.sh` checks the age of the dev extras too, and installs the pinned pip first when the pip of `.venv` is older than 26.1.
- The watch of `forepass tools check` now reads `opendev.org`, so it checks the tag of a part hosted there, such as stevedore (#319).

## 2026-12-29

### Added

- `forepass code`, `mutate`, and `fuzz` take `--force-fail-on-findings --finding-level <LEVEL>` (#516). The run then fails on each new finding at `medium` or `low` too, as the design brief's decision O2 says. The default level stays `high`. `run.json` records the level as `finding_level`, `summary.md` names a lower one, and the console says why a run exits with status 1.
- The variable `FOREPASS_CONTAINER_RUNTIME` now chooses the runtime of a scan too, as it does for the build scripts (#516). It wins over the setting `container_runtime`, where a per-target file wins over the global file.
- The agent brief gives each group a fix for its rule, and a link to the rule's page when ForePass knows it (#514). Each of the 117 rules that ForePass writes has its own fix, and another tool's rule gets the fix of its category. Each item now shows the tool's message, so two issues at one line read apart. The message is one capped line in a code span, with each value that looks like a key masked.
- A run whose checks all completed, but one of which waits for a setting, exits with status 4 (#518). Examples are a missing network grant and Java code with no build. The new setting `unconfigured_checks = "exit-0"` makes such a run exit 0.
- A check that you disabled in writing, such as `infer = false` or a grant of "none", does not wait, so it gives no status 4. `not-tested.md` and `report.html` list it under "Checks that your settings disable". `run.json` marks each skip with `declined` or `awaits_setting`.
- The settings `plpgsql_check = false` and `java_build = false` disable plpgsql_check and the Java build (#518). The Java build's setting also disables each tool that reads class files.

- The source `watch` of `forepass tools check` reports each notice that a part is deprecated (#502). It reads the field of deprecation of npm, NuGet, Maven Central, PyPI, Go, and Hackage. It reads each repository's description, and the README of an inactive repository. An inactive repository with no notice is now listed, and it does not set the exit status, unless the new global setting `tools_check_inactive` is "item".
- The source `watch` of `forepass tools check` compares each part with its baseline (#492). It reports an archived, inactive, renamed, or moved repository, a new owner, and a new license on the default branch. It reports a moved tag, a newer build behind a floating image tag, a moved release's image tag, and a change of maintainers. It reads each image digest with HEAD, so no registry counts a pull. The global setting `tools_check_inactive_days` sets when a repository counts as inactive.
- An entry of `tools.reviewed.toml` can cover an item of the source `watch`, by part and kind, with the state that it reviewed (#492).
- `tools.reviewed.toml` records each advisory of ForePass's own parts that a person reviewed, so a known advisory no longer fails each run of `forepass tools check` (#498). An entry stops applying when its pin changes, when a source names a fix, or after its review date. The report lists each reviewed advisory with its reason, and it names each stale entry. The list holds the five open CVEs of Ubuntu noble's git and one of gitleaks, each with a reason from ForePass's own code.
- `tools.parts.toml` records ForePass's own runtime dependencies from `pyproject.toml`, so `forepass tools check` reads their advisories too (#499). PyYAML is one part, which both ForePass and djLint's image use. A new runtime dependency with no part, or with no exact pin, fails a test.
- When no source names a fix for an advisory, `forepass tools check` names the newest release past the pin, with its date (#491). On 28 December 2026, no source named PyYAML 6.0.5 as the fix for CVE-2026-142207, though its release notes did.

### Changed

- Four base images use their newer builds, which the user approved (#500): Temurin 21, Python 3.12, Node 22, and Debian bookworm. Each met the seven-day rule. The builds of postgres 17 and the .NET SDK 10.0 wait for the rule.

### Fixed

- A run no longer lists `min_tool_age_days` under "Settings with no effect", since the check of a Gradle release reads it.
- The user guide no longer lists `--profile` as a common option (#516). It marks the live, cloud, artifact, explore, and pack commands as planned, and it lists the real options of each command.
- An installed wheel now scans outside the checkout (#515). The wheel holds `tools.lock`, `tools.parts.toml`, `tools.reviewed.toml`, `config/global.toml`, the Opengrep rules, and `containers/`. ForePass reads them from its installation, or from the root of its own checkout. It never reads them from the working folder, or from any other folder above the installation. The message for a missing self-built image names its build script in the installation. The build backend is pinned to setuptools 84.2.1.
- A scan never pulls an image, even one pinned by digest (#512). Each container runs with `--pull never`. A runner whose image is not on the machine starts no container, and its message names the command that pulls or builds the image. The run exits with status 3.
- `run.json` has the new field `images`, with the image ID of each container that the run started, and who started it (#512). The pins of `tools.lock` stay under `tools`.

- A network grant takes only its documented modes and `"none"` (#511). Before, any string but "none" or "off" granted the network, so `dotnet = "false"` opened it. TruffleHog passed its value to `--network`, so `"host"` would have shared the host's network. Any other value now stops the run, and the error names the modes.

- ForePass refuses to run as root or in group 0, and stops before it starts a command or writes anything (#510). Before, a root host gave each container `--user 0:0`. The container builder also refuses a given user of 0, a group of 0, or the name root.
- Each container now runs with `--init`, so a crashed tool ends (#510). The test VM installs `catatonit=0.1.7-1`, Podman's init, and `forepass init` updates an older VM in place.

- PMD's CloseResource now counts `shutdown()` and `shutdownNow()` as a close only for a thread pool (#509). Before, a `shutdown()` of any class hid an unclosed stream, since PMD matches the method by its name alone. A second CloseResource check, `CloseResourceExecutor`, now checks `ExecutorService` with those methods. ForePass drops each finding of the first check on an `ExecutorService` variable. An XPath rule of its own reports the place of each one. An annotation with `"PMD.CloseResource"` hides a finding of either check.
- The suppression scan now reads a `.java` file's comments and strings across lines (#509). It finds a `@SuppressWarnings` whose `(` is on the next line. It no longer counts an annotation in a comment or a `// NOPMD` inside a string.

- An accepted risk now covers only the twin of its own finding, in the order that the merged view pairs them (#508). Before, an entry for one Compose finding also accepted two dclint results at the same line, so the second issue did not fail the run.
- An expired acceptance of a high finding now fails each run, as the user chose (#508). A removed acceptance fails the run where it ended. `diff.md` lists each finding whose acceptance ended. Before, the run exited 0 and the diff said "No change from the baseline".

- The scan's `diff.md` and `forepass diff` now use one comparison, so the same two runs give the same result (#505). Before, after you added a path to `exclude_paths` or a suppression covered a finding, the scan reported no fix and `forepass diff` reported one. Each run now records its suppressed findings and its scope in `run.json`, and both comparisons list such findings apart from the fixed ones.
- `summary.md` and `diff.md` now name each new suppression entry, with its source file and what it covers, even when it matches nothing (#505). Before, neither named a new entry, and a diff with only a new entry said "No change from the baseline".
- `summary.md` and `report.html` now count a fixed issue once, as they count a new one, even when two tools reported it (#505). `diff.md` now counts a new accepted risk once for each register entry.

- A suppression entry with a field that ForePass would misread now stops the run when its file loads (#507). Before, a misspelled `rul` matched every rule, and `paths = "vendor/"` matched every path. The error names the file, the entry, and the field. An empty list of paths is now an error too, at every layer.
- The suppression fields `version` and `message`, which the design brief describes, now narrow an entry (#507). Before, ForePass ignored them, so the entry applied to every version and message.
- No suppression entry now removes the record of a suppression comment or of a tool's ignore file, in any mode (#507). Before, an entry for `forepass.suppression-comment` removed it.
- An error in the merge of a configuration file now names the file.

- An explicit `--baseline` that ForePass cannot read now stops the run before it writes anything, and the error names the value (#506). Before, a missing file, half of a JSON file, or an empty JSON object became an empty baseline, so each finding was new. `--baseline` now takes a run identifier of the output folder, as the design brief says.
- The exit status table now says that a run that stopped on an error exits with status 1 (#506). The code did this before, and the table did not say so.
- Each target now takes its automatic baseline only from its own finished runs (#504). Before, the first scan of a second target in a shared output folder compared with the first target's run. Its high finding was then "existing", and the run exited 0. The same target means the same `origin` remote and path in the repository, or the same folder outside Git.
- The suffix of a run folder now sorts as a number in the choice of a baseline, so run 10 comes after run 9 (#504). A folder whose run did not finish is never the baseline. `run.json` records the target's identity, the baseline that the run chose, and that the run finished.
- A true or false setting with another value, such as `infer = "no"`, now stops the run when its file loads (#518). Before, the value failed only in its runner, after the other runners had run.

- A run whose needed check did not complete now exits with status 3, unless a new high finding gives 1 (#503). Before, it exited with status 0. A skip with nothing to check, or one that waits for your settings, does not count. `not-tested.md` and `report.html` now list each check that did not complete, with each file and unit that it did not read. `run.json` records whether each runner's check completed, and what it did not read.
- Output that a tool's own format does not allow is no longer a clean result (#503). Before, a tool that wrote only `{`, or nothing, gave zero findings. Bandit, detect-secrets, djLint, ESLint, gitleaks, the Jinja check, Ruff, and the .NET runner did so. These now count as not checked: a template that the checker never confirms, and a file that ESLint could not parse. So do a broken line of TruffleHog's output and a .NET project that did not build. So an earlier finding in them is not reported as fixed.
- `forepass mutate` and `forepass fuzz` also exit with status 3 when their check waits for your settings, such as a build grant (#503). Each command names the one check that you asked for, so a skip leaves it not done.
- The table of runners in `summary.md` says whether each runner's check completed (#503).
- A FreeMarker or Velocity template with a syntax error counts as checked, since the error proves the parse (#503).
- Error Prone counts a module whose pass crashed or left a broken record as not checked (#503). Before, its earlier findings counted as fixed.
- No report copies a tool's own error text or output any more (#513). Before, up to 200 characters of standard error, the end of a build log, or a compiler's message could reach `summary.md`, `not-tested.md`, and `report.html`. A report now names the tool, the step, the exit status, and what to do next. The Maven and Gradle builds name a known cause in fixed words, such as "Maven could not resolve its dependencies." Jazzer names the class of an exception, and plpgsql_check's notes name a known cause. PMD names the entry of `pmd_extra_rules` that its error mentions.
- The report of `forepass tools check` names each registry that the advisory sources read, for a fix's date and the newest release (#491). Before, it named only each source's own host.
- `forepass tools check` orders the versions of an Ubuntu package in Debian's order, so a fix such as `1:2.43.0-1ubuntu7.5~24.04` no longer counts as past the pin (#491).
- A review in `tools.reviewed.toml` also stops applying in two more cases (#498). A source names a commit that fixes the advisory, or a release past the pin appears. The global setting `tools_reviewed_lapse_on_release = false` keeps a review when only a newer release appears.
- ForePass's YAML loader turns a base-60 float, a date that does not exist, and deep nesting into a YAML error (#496). Before, each raised another error, which stopped the step.
- ForePass and djLint's image pin PyYAML 6.0.5, which fixes CVE-2026-142207 (#496). The user approved the upgrade from 6.0.4.

## 2026-12-28

### Added

- `forepass tools check` reads advisories for each part of each tool, from OSV, the GitHub Advisory Database, and each part's own repository on GitHub (#491). An advisory that two sources show counts once. Each advisory names its fix and the day that the fix came out, with the seven-day rule. NVD gives each CVE's severity, and CISA's catalog marks each exploited CVE. The global setting `tools_check_nvd_cpe` also searches NVD by each part's CPE, which `tools.parts.toml` now records. The report lists each part that a source has nothing to read for.
- ForePass pins ASM 9.11.1 in the PIT image, which fixes CVE-2026-112046 (#495). `forepass tools check` found the CVE through OSV, by the commit of ASM's tag.
- ForePass pins Opengrep 2.2.0, which fixes GHSA-6m8v-5hp8-q8qm (#493). A run of the advisory's proof of concept showed that ForePass was not exposed, since it runs Opengrep with `--x-ignore-semgrepignore-files`. Each 2.2.0 binary matches the digest of its release asset. Its sigstore signature verifies against a certificate for Opengrep's release workflow at the tag's commit. A new image test shows that 2.2.0 still does not read a lambda in a field's initializer in the cross-file mode.
- `tools.parts.toml` records each part of each tool: 91 parts, as 77 packages and 14 images (#489, #490). Each part has its baseline at pin time: its repository, release tag and commit, license, and GitHub IDs. `scripts/refresh_tool_parts.py` fills the baseline from each part's own registry, `git ls-remote`, and GitHub's API. A test checks that the record holds each pin of each Dockerfile, build script, requirements file, `package.json`, and `tools.lock`, with each shell variable expanded. A value written by hand is marked, with its source in a note, and a new version clears the old baseline. The `ubuntu` source of `forepass tools check` also checks the Ubuntu packages that the images pin.
- `forepass tools check` reads public services about ForePass's own tools, and reports each pin that needs a look (#488). Its first source is Ubuntu's archive, through Launchpad, for the test VM's package pins. It names a pin that Ubuntu no longer publishes, and a newer build in Updates or Security. The command contacts no service unless the global setting `tools_check_network = true` allows it, and the global setting `github_login` chooses how later sources call GitHub. It writes only to the folder of `--out`.
- PIT and Jazzer read a Gradle module's own class folders of Groovy, Scala, and Kotlin (#483). PIT runs Spock specs and Kotlin tests, and a Java test that calls a Groovy class of its module finds it. By default PIT mutates the classes of Java files only. It skips each Kotlin or Scala class in the Java folder, where Maven's plugins write them, and the setting `pit_other_languages = true` mutates them.
- `forepass init` names each pinned package that Ubuntu has replaced, with the build that Ubuntu offers now, and stops the VM (#482). Lima reports the VM as ready even when its setup failed, so ForePass checks the setup's marker itself. A scan checks it too, before it sends anything.
- Jazzer stops a test VM that its run started when the session fails to open (#481).
- With `test_vm = true`, `forepass fuzz` runs each fuzz test in ForePass's test VM, as `forepass mutate` does (#481). A fuzz test may start its own containers there. Each step gets the fuzz test's corpus and stored inputs, and brings back the corpus and the new failing inputs.

### Fixed

- ForePass reads each YAML file of a target with a loader of its own, which keeps an overlong integer as text (#496). Before, a planted base-60 integer such as `1:59:59:...` stalled the read, from CVE-2026-142207 in PyYAML 6.0.4. In a 2 MiB Compose file, the stall took 107 seconds. A decimal of more than 4300 digits stopped the step with an error.

## 2026-12-27

### Added

- The pack `forepass-ai-java` covers the rest of category 3 for Java (#473). A tool's argument in a shell, SQL, a script, a file path, or an outbound address is row T03-04. A model from a source that can change, or in Java serialization, is row T03-09. A model loader that reads what a request names, with no size check, is row T03-10.
- ArchUnit 1.5.1 and jdeps check Java code against the design that the new section `[architecture]` describes (#474). Each reads which class uses which from the Java build. ForePass checks both with the same rules, and the merged view counts each issue once. Build the image with `containers/archunit/build.sh`.
- The architecture rules cover three rows (#474). A layer that uses a layer above it, or that skips a layer, is row T07-01. A use that a forbidden dependency names is row T07-02. Components that depend on each other in a cycle are row T07-03. Without components, the run's message counts the package cycles.
- The section `[tenancy]` names the target's tenancy model and tenant column (#473). With the model `column`, the tenant check of row T03-07 names a vector search without the tenant filter that most of the target's searches have. The key `outlier_share` sets how many is most.
- `forepass code` runs on a slice of the target: the folders and files that the option `--path` or the setting `paths` names (#469). Each tool reads only the slice, and the run drops each finding outside it. Each slice keeps its runs in `code/<SLICE>/` under the output folder, so it compares only with its own last run. The summary and `run.json` name the slice of each run. `--path .` checks the whole target when the setting names a slice.
- `forepass diff` compares only the paths that both runs covered, when one of them is a code run on a slice (#469). It counts the findings that it omits.
- `forepass mutate` and `forepass fuzz` run PIT and Jazzer on a target that names its own build command (#468). ForePass sets the variable `FOREPASS_TESTS` to `true` for them, and the command compiles the tests and writes the test-scope classpath. With the grant `maven = "resolve"` or `gradle = "resolve"`, ForePass adds the JUnit Platform launcher that the tests lack. PIT reads the `pitest-maven` settings from the module's pom and its parents.

### Fixed

- A ForePass comment also drops the findings of its rule's twins on its line and the line below (#474). Before, it dropped only the rule it names, so another tool's finding of the same issue stayed. A suppression in a configuration file already covered twins.
- Jazzer reads a target's `jazzer.` parameters from the first `junit-platform.properties` on the classpath, as JUnit does (#468). Before, it read only the test classes folder, so it missed the file of a Gradle build, in `build/resources/test`.
- When ForePass cannot copy a JUnit jar that the tests need, the summary of the Java build names the jar and Maven's first error (#468). Before, PIT pointed to a log that the run removes.

## 2026-12-26

### Added

- ForePass's Opengrep pack `forepass-ai-java` checks Java code that calls a model, with LangChain4j, Spring AI, or the OpenAI or Anthropic SDK (#473). Six rules cover rows T03-01, T03-03, T03-05, T03-06, and T03-08. Opengrep now runs with `--enable-interfile`, so these rules follow a value across files.
- Each Java image holds the Temurin 25 JDK beside Temurin 21 (#476). The images are the Java build, PMD, SpotBugs, Error Prone, Infer, PIT, and Jazzer, and each tag ends in `-jdk25`. A module that compiles for Java 22 to 25 runs on JDK 25, and any other module on JDK 21.
- The Gradle build compiles a project that asks for Java 22 to 25 on JDK 25, from Gradle 9.1.0 on (#476). Gradle runs on JDK 25 when the build's daemon JVM file asks for a JDK newer than 21. A task can ask for a JDK newer than 25 but set a release that JDK 25 covers. It runs on JDK 25, and the summary names it.
- The Maven build compiles a module whose release, source, or target is 22 to 25 with the javac of JDK 25 (#476).
- A Gradle build of the copy gets a new git repository of one commit, so a task that calls `git` runs (#475). The repository holds the copy's files, with a fixed author and date. The copy never gets the target's history.
- A new command, `forepass init`, creates ForePass's test VM, a Lima VM named `forepass-tests` (#466). It runs on macOS with Lima 2.3 or later. The VM has no shared folder, no port forward, and no access to the host's loopback. The command probes the VM, then stops it. A scan never creates or deletes the VM.
- The setting `test_vm = true` runs PIT's tests in the test VM, where a test may start its own containers, such as with Testcontainers (#466). Only the target's own `forepass.toml` may set it. Each module's PIT container holds the socket of the VM's rootless Podman, as the VM's test user. A scan starts a stopped VM and stops it at the end.
- The grant `[network] testcontainers = "pull"` lets the test VM download the images that the tests name, through read-only mirrors of Docker Hub, GitHub's registry, and Quay (#466). PIT's note names each image that a mirror served the tests, with its digest. A test's containers on a network of their own find each other by name.
- Before each run, a probe tries each route out of the test VM's containers (#466). It tries the host's LAN address and loopback, the internet, DNS, and the VM's SSH server. An open route stops the run, and PIT's row says why. Between runs, the VM keeps no file, process, or image of the test user.

### Fixed

- Opengrep's note names each rule file that did not load and each file that Opengrep could not fully parse (#485). The vendored elttam rule `generic/jsp-likely-xss.yaml` uses the join mode, which Opengrep 2.1.0 does not load, so it never ran. ForePass no longer vendors it.
- ForePass's Java build image also holds Temurin 17, and a Gradle toolchain that asks for Java 17 or older compiles on it (#484). Before, such a project compiled on JDK 21, where an older Groovy release, such as Groovy 4.0.4, could not compile. The image tag is now `forepass/java-build:3.10.3-jdk17-jdk25`, so build it again with `containers/java-build/build.sh`.
- The Gradle build's download step also resolves the compiler classpath of each Groovy and Scala task (#480). Before, a module with Groovy or Scala code could not compile in the step with no network. A note now says when a Groovy, Scala, or Kotlin compile fails in a module whose Java code compiled.
- A module of the Gradle build puts its own resource folders on its classpath, test resources first (#466). Before, a PIT test that loaded a file of its resources, such as an SQL script, failed. Gradle keeps resources apart from classes, and its classpath configurations name neither.
- A name in the `[network]` table that is not a grant stops the run with an error, which names each grant (#477). A typo, or a setting placed under the `[network]` header, no longer leaves a tool offline with no word.

## 2026-12-24

### Added

- osv-scanner 2.7.1 checks the dependency files of each ecosystem for known vulnerabilities, row T02-01, from the self-built image `forepass/osv-scanner:2.7.1` (#472). It runs only with the grant `[network] osv = "download"` in the target's `forepass.toml`. Its container with the network reads only seed files that ForePass writes, one package per ecosystem. It downloads the OSV database into `osv-db/` of the output folder. A second container scans copies of the dependency files with no network.
- For each Maven module that the Java build compiled, osv-scanner also reads the exact coordinates of the module's classpath (#472). Offline, osv-scanner reads only the direct dependencies of a `pom.xml`, so this adds the dependencies of a dependency and the versions that a BOM manages.
- A finding of osv-scanner names its advisories, the CVSS score, the fixed versions, and the line of the dependency file (#472). A score of 7.0 or more is an error. The runner drops `IgnoredVulns` and `PackageOverrides` of an `osv-scanner.toml`, per decision D36, and names the file. A `conan.lock` is not checked, since OSV publishes no ConanCenter database.
- An osv-scanner finding names a test or dev dependency, and a package that is a module of the target itself (#472). The same package in two files gives a finding in each.
- osv-scanner names what it could not check (#472). That is a file that it could not read, or the files of an ecosystem whose database did not load. It is also the transitive dependencies of a Maven module that did not compile. Their earlier findings count as not checked, not as fixed.
- OWASP Dependency-Check 13.1.0 checks the jars of a Java project against the NVD data, row T02-01, as a second opinion after osv-scanner (#458). It runs from the self-built image `forepass/dependency-check:13.1.0`. It reads the jars on each resolved module's classpath, and the jar, war, ear, and aar files of the target.
- Dependency-Check runs only with the grant `[network] nvd = "download"` in the target's `forepass.toml` (#458). The value chooses the source: the project's mirror by default, `nvd-feeds` for the NVD's own feeds, or `nvd-api` for the NVD API. The API key comes only from the environment variable `NVD_API_KEY`, and no command line or report shows it.
- The NVD data refreshes in a staging copy of `nvd-db/` in the output folder, with no file of the target (#458). Only a refresh that finishes replaces the database. The scan runs with no network, on a copy of the data.
- A Dependency-Check finding names the module's `pom.xml` and line, the CVE, the CVSS score, the fixed versions, the matched NVD product, and its confidence (#458). By default, only a CVE in the CISA catalog of known exploited vulnerabilities is an error, and each other finding is a warning. The setting `dependency_check_level = "score"` also makes a score of 7.0 or more an error.
- A Dependency-Check suppression file is a note in category 12, and ForePass does not apply it (#458). ForePass applies the `add` entries of a hints file, and drops its `remove` entries, per decision D36.
- When osv-scanner and Dependency-Check report the same CVE of the same package version, the merged view shows one row that names both (#458). An accepted risk of one covers the other's finding of that CVE, and no other.
- ForePass's own Java build builds a Gradle build, with the grant `[network] gradle = "resolve"` in the target's `forepass.toml` (#467). The grant has its own name, because Gradle runs the target's settings and build scripts with the network.
- The Gradle build runs the exact release that the target's wrapper names, and never the wrapper itself (#467). ForePass downloads the release from services.gradle.org into `gradle-dists/` in the output folder. On each run it checks Gradle's SHA-256 and the PGP signature against Gradle's keys, and the seven-day rule. The setting `java_build_gradle_version` names another final release.
- The Gradle build resolves each configuration with the network, then compiles a copy with Gradle's `--offline` flag and no network (#467). Each project's toolchain compiles on a JDK of the image, for the release that it asks for. A compile task that needs a JDK newer than the image's is skipped, and the summary names it.
- For each Gradle project, the build gives the tools its classes, classpaths, and javac options, and its dependencies with a Maven scope (#467). It reads the classpaths of each source set, such as `integrationTest`. A classpath that Gradle cannot resolve is named, and osv-scanner and Dependency-Check count that project as not fully checked. osv-scanner, Dependency-Check, SpotBugs, PMD, Error Prone, Infer, PIT, and Jazzer read Gradle projects through it. A dependency finding names the project's `build.gradle` or `build.gradle.kts`.


### Changed

- ForePass's own Java build lists the dependencies of each module, with the scope of each, through `dependency:list` (#472).
- A finding can carry the issue that it reports, such as one advisory of one dependency (#458). The merged view and the shared accepted risks then join two tools only on the same issue.
- A container can take an environment variable by name only, so its value never shows in the command line (#458).
- The Java build image `forepass/java-build:3.10.3-jdk25` holds Gradle's release keys from gradle.org/keys (#467).
- PIT's note about the settings that it did not use says "PIT setting(s)", since they can come from the Gradle plugin too (#467).
- osv-scanner and Dependency-Check name the Gradle files of a Gradle build that the Java build did not read (#467). Their earlier findings count as not checked, not as fixed.

### Fixed

- A run no longer masks `languageVersion=25` as one token (#467). A run with `=` inside it is a name and a value. Where the old rule masked the run, the new one shows only two parts. A name without a key's shape shows, and so does a number of at most four digits. So `password=Xk92mPq7Lw3` stays masked.
- The example `java_build_command` passed `-Dmdep.includeScope`, which the dependency plugin ignores, so its classpath held every scope. It now passes `-DincludeScope` (#472). ForePass's own build drops the flag that had no effect. Its classpath holds every scope, as before.

## 2026-12-23

### Added

- The command `forepass fuzz` runs Jazzer 0.30.0 on the fuzz tests of Java code, from the self-built image `forepass/jazzer:0.30.0` (#461). It finds each method with `@FuzzTest`, and each class with a public static `fuzzerTestOneInput` method, in the compiled classes. Each fuzz test runs for 5 minutes by default.
- The FreeMarker and Velocity template checks find an image without alternative text, row T18-04, and a form field without a label, row T18-06 (#462). Each is a warning in category 18. They follow the pass conditions of axe-core 4.14.1, and a tag that template code changes gives no finding. The setting `template_accessibility = false` skips them.
- A crash, a timeout, or an out-of-memory input of a fuzz test is a warning, for row T11-01 (#461). A finding of Jazzer's bug detectors, such as OS command injection, is code security. It is an error for critical and high severity, with the row of its detector.
- The fuzz state in `fuzz/state/` keeps each fuzz test's corpus and failing inputs between runs (#461). Each run replays the stored inputs first, and moves an input that passes now into the corpus. Each new failing input is replayed on its own before it is reported. A corpus that the project commits in `.cifuzz-corpus` seeds it.
- A finding of an earlier run is not fixed when its tool did not run, or could not check its fuzz test or PIT module. The summary, `diff.md`, and `report.html` count it as not checked. The run keeps it in `unchecked.sarif`, so the next run, and `forepass diff`, compare against it (#470).
- Each runner that could not check a file or a module names it. This covers a file that a linter could not parse and a template that a check could not read. It also covers a module that did not compile, or that Infer could not capture. An earlier finding there is not checked, and not fixed. A run from before this change names no unit. So the first run after it can still count a Jazzer, PIT, or JaCoCo finding as fixed.
- A runner that skips because the target has nothing for it to check counts its earlier findings as fixed. ShellCheck with no shell script is one example. Before, they stayed not checked in every later run.
- The settings `fuzz_minutes`, `fuzz_input_seconds`, and `fuzz_memory_mb` set the limits of each fuzz test (#461). The defaults of the last two are the limits of OSS-Fuzz. The options `--module` and `--classes`, and the settings `fuzz_modules` and `fuzz_classes`, run a slice.
- The Jazzer runner replaces the parameters of a module's `junit-platform.properties` that hide findings, such as `jazzer.disabled_hooks`, and names them, per decision D36 (#461). It runs its own Jazzer in place of the target's, and names the target's version.
- A Jazzer finding names the first three frames of the target's code in its stack, since the fault can sit in a caller (#461).

### Fixed

- PIT failed on a module that names only `junit-jupiter-api`, with UNKNOWN_ERROR, since Surefire adds the Jupiter engine only while the tests run (#461). ForePass's build with tests now adds that engine and the platform engine, at the versions that Surefire would use. On ethlo/itu, PIT then ran the tests of one package.

### Changed

- The class file reader reads each method and its annotations, besides the header (#461).
- `forepass mutate` and `forepass fuzz` share the track code that builds a Java target with its tests (#461).
- A runner can ask for a container whose `/tmp` allows programs to run. Only Jazzer asks, since it loads its native driver from there (#461).

## 2026-12-22

### Added

- Nine ForePass Opengrep rules check Java code and Keycloak extensions (#451). The Java rules cover redirects joined from strings, tokens read with no signature check, and replay guards in memory. They also cover secrets in logs and outbound calls with no timeout. The Keycloak rules cover realm resources with no check of the caller, and authenticators that clear or set the session's user. A last rule finds a mapper that copies an upstream token into a claim. The token rule reports notes, and the timeout rule gives notes in category 8.
- The merged view counts a line once when two tools report it (#451). The `clearUser()` rule pairs with javac's deprecation lint, and the redirect rule with Find Security Bugs' `UNVALIDATED_REDIRECT`.
- A ForePass Opengrep rule can name its taxonomy row with `forepass-row` in its metadata (#451). The finding takes the row's category, and keeps the row in its `forepass/row` property.
- Infer 1.3.0 runs over the Java build by default, and the setting `infer = false` skips it (#459). It reports data races, deadlocks, null dereferences, and resource leaks across methods and modules. The image `forepass/infer:1.3.0` is built for linux/amd64, so an arm64 host runs it under emulation. The setting `infer_skip` omits issue types.
- The Infer runner honors the checkers, issue types, and taint options that a target's `.inferconfig` adds, and names each option that it drops (#459). It honors `@infer-ignore` comments in the inline mode `always`. The suppression check counts these comments and `@SuppressLint` annotations that name an Infer issue type.
- Infer's races, null dereferences, and leaks merge with SpotBugs, PMD, and Error Prone at one line (#459). Error Prone's `GuardedBy` joins the race group. A new null group holds Infer's null dereference, NullAway, and SpotBugs' `NP_NULL_ON_SOME_PATH` and `NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE`. A leak is reported once, at the line that leads to the allocation.
- The JaCoCo import reads the JaCoCo XML reports that a target's own build wrote, and gives each module's line coverage in its note (#460). A module below the limit of the setting `coverage_minimum` is a finding, for row T10-04. The setting `jacoco_reports` names more reports.
- A host that cannot run the amd64 Infer image skips Infer with a hint, and does not fail the run (#459).
- The command `forepass mutate` runs PIT 1.31.0 on Java code, from the self-built image `forepass/pit:1.31.0` (#460). A line whose changes no test catches is a `pit.survived` warning, and a line that no test runs is a `pit.no-coverage` warning, for row T10-05. The options `--module` and `--classes` run a slice of the target, and each slice keeps its own runs and baseline. ForePass's own Maven build compiles the tests for it, and copies the JUnit Platform launcher.
- The suppression finder counts PIT's `@DoNotMutate` and `@CoverageIgnore` annotations (#460).

### Fixed

- The suppression finder stopped the code track on a Java file with an `@infer-ignore` comment or an `@SuppressLint` annotation. Infer had no label in its table (#459). PIT's annotations had the same defect before release (#460).
- A container that ran out of time kept running, because the command runner killed only the runtime's client. Each container now has a name, and the runner stops it by that name (#460).

### Changed

- The javac options of the Error Prone pass moved to `javac_calls.py`, which the Infer capture shares (#459).

## 2026-12-21

### Added

- Error Prone 2.54.0 checks Java code in a javac pass over the Java build, from a self-built image (#449). It runs the 497 checks that the authors enable by default. Each finding takes the level of its ForePass category, so maintainability and performance checks are notes. Three checks that report code that cannot work are errors. Each finding names its taxonomy row.
- NullAway 0.14.4 runs in the same pass (#449). It checks code that JSpecify's `@NullMarked` marks, or the packages of files that use a `@Nullable` annotation. The setting `nullaway_annotated_packages` names the packages instead.
- javac's deprecation warnings report calls to deprecated and removed APIs as notes in row T06-09 (#449, part of #434).
- The setting `errorprone_skip` disables Error Prone checks, NullAway, or the deprecation warnings (#449). A name that is none of these fails the Error Prone run.
- The pass runs each check that a target's own Error Prone flags enable, and takes the packages of the target's own NullAway options (#449). It still runs the checks that the target disables, and the runner's note names them.
- The merged view counts an issue once when Error Prone, PMD, or SpotBugs report it at one line (#449). 16 Error Prone checks have a twin or an overlap.
- The suppression comment check counts `@SuppressWarnings` values that name an Error Prone check, NullAway, or a deprecation lint (#449). It counts them in the main code that the pass compiles. The setting `errorprone_suppressions = "everywhere"` counts them in every Java file.
- The taxonomy has row T06-17, for a malformed documentation comment, which Error Prone's Javadoc checks find (#449).
- ForePass's own Java build runs javac through a wrapper that copies javac's arguments, so the Error Prone pass uses each module's own options (#449). The wrapper passes Maven's JVM options, such as those of `.mvn/jvm.config`, to javac.
- The setting `java_build_skip_plugins` also skips Animal Sniffer, which downloads an API signature (#449).

- SpotBugs 4.10.5, with Find Security Bugs 1.14.0, checks the classes of the Java build, from a self-built image (#448). It runs the patterns that the authors enable by default. Each finding takes the level of its ForePass category, so malicious code, bad practice, style, and performance are notes. Six patterns that report code that cannot work are errors. Each finding names its taxonomy row.
- The settings `spotbugs_skip`, `spotbugs_threshold`, and `spotbugs_effort` change what SpotBugs reports (#448). A name in `spotbugs_skip` that is not a SpotBugs category or bug pattern fails the SpotBugs run.
- The merged view counts an issue once when PMD and SpotBugs report it at one line (#448). 28 PMD rules have a SpotBugs twin or overlap.
- The suppression comment check finds SpotBugs' `@SuppressFBWarnings` annotation, and reports a SpotBugs filter file (#448).

- The taxonomy has 14 new rows, so that each SpotBugs bug pattern has one (#448). They hold injection into another interpreter, connections without TLS, broad permissions, entry points, internal state that other code can change, contract breaks, and avoidable work.

### Changed

- PMD's `DoubleCheckedLocking` and `CollectionTypeMismatch` give warnings, not errors (#448). Each also reports code that works: an immutable object, or two kinds of list that `equals` compares by their elements.
- PMD 7.30.0 checks Java source, from a self-built image (#450). It runs 63 rules that serve a taxonomy row. They find logic defects, swallowed exceptions, unclosed resources, concurrency defects, hard-coded crypto keys, dead code, deprecated APIs, and tests that never run. It uses the classpath of the Java build when it ran.
- The setting `pmd_extra_rules` adds PMD rules or whole PMD categories (#450).
- PMD's `CloseResource` rule checks every `AutoCloseable` object, as PMD's own default does. It does not report an object that a framework owns, such as the `KeycloakSession` of a request. A list of methods, each from its API's source, names these objects (#450).
- The settings `pmd_close_resource_types` and `pmd_close_resource_allowed_methods` change the types that `CloseResource` checks and the methods whose result it skips (#450).
- The suppression comment check finds PMD's `NOPMD` comment, and the Java `@SuppressWarnings` values that PMD honors (#450).

- The Velocity parse uses Velocity 2.5 to parse each `.vm` and `.vtl` template (#455). It reports `velocity.syntax-error`. It registers each custom directive of the target's Java code, so a template that uses one parses as it does in the application.
- The settings `velocity_block_directives` and `velocity_substituted_templates` are new (#455).

- The FreeMarker parse uses FreeMarker 2.3.35 to parse each `.ftl`, `.ftlh`, and `.ftlx` template (#454). It uses the output format that the application sets, and reports `freemarker.syntax-error`. The setting `freemarker_output_format` names the format for a `.ftl` file outside a Keycloak theme.

### Fixed

- ForePass's own Java build compiles a project that uses the buildnumber or git-commit-id plugin (#447). These plugins read git, and the copy has no `.git` folder.

- ForePass's own Java build keeps each classpath jar that Maven reads from the image's own repository (#447). It copies the jar into the work folder, so the tools that read the classpath get it. Before, such a jar was omitted.
- The FreeMarker checks keep each folder of a Keycloak theme. A theme that `keycloak-themes.json` names was lost when another folder held the same theme with a `theme.properties` file (#454).

## 2026-12-20

### Added

- The Maven build check reads poms, settings files, `.mvn` files, and build scripts, inside ForePass. It reports a version range, `LATEST`, `RELEASE`, or an outside `-SNAPSHOT`, a plugin without a version, a repository, mirror, or wrapper download over plain HTTP, a property that turns off TLS checks, a repository that ignores checksums, a Maven wrapper with no checksum, and each build extension. It skips the test fixtures in `src/test` and `src/it`. See `docs/forepass/maven-build.md` (#463).
- The setting `maven_test_fixtures` makes the Maven build check read the Maven files in `src/test` and `src/it`, which it skips by default (#463).
- The Dependabot coverage check covers `npm` and `bun`, with npm, Yarn, lerna, and pnpm workspaces. It leaves out manifests in test fixture folders, unless the setting `dependabot_test_fixtures` is true (#464).
- The Dependabot coverage check covers `pip` and `uv`, with requirement includes and uv workspaces (#464).
- The Dependabot coverage check covers `nuget`, with solutions, `.proj` files, project references, and central package versions (#464).
- The Dependabot coverage check covers `gomod`, with Go workspaces (#464).
- The Dependabot coverage check covers `gradle`, with subprojects, included builds, version catalogs, and script plugins. Its fixture folders now include documentation snippets and Gradle test source sets (#464).
- The Dependabot coverage check covers `docker-compose` (#464).
- The Dependabot coverage check covers `cargo`, with workspace members (#464).
- The services check reads the class files of the Java build (#452). A services line whose class neither implements nor extends the service is `java-services.provider-not-subtype`. The check also reads a line that names a class of a dependency jar.
- The Java build stage compiles a copy of a Java target once per run, for the tools that read class files (#447). When `java_build_command` and `java_build_image` are set, it runs the target's own command in the target's own image, with no network. Otherwise, the grant `network = { maven = "resolve" }` lets ForePass's own image, `forepass/java-build:3.10.3`, download with pinned Maven goals. That image then compiles with no network.
- The settings `java_build_classpath`, `java_build_profiles`, `java_build_maven_config`, and `java_build_skip_plugins` are new (#447).
- The .NET runner's copy now keeps a source folder named `build`, `out`, or `vendor`. It omits `bin` and `obj` only beside a project file (#447).
- The Dependabot coverage check reports one note for an ecosystem whose entries watch under a quarter of its folders, with at least 20 unwatched. The setting `dependabot_thin_coverage = "each"` reports each folder instead (#465).
- The Velocity template check reads each `.vm` and `.vtl` file, inside ForePass. It reports a macro call that no template defines, `#evaluate` or the Velocity Tools `$render.eval` on a value, and a reference that reaches Java reflection, such as `.getClass()`, or a member of the Velocity Tools `$class`. A rule for unescaped references in HTML is off until the setting `velocity_html_templates` names your HTML templates. It reads the custom directives of the target's Java code. The settings `velocity_macros` and `velocity_escapers` name macros and escaping methods from outside the target. See `docs/forepass/velocity.md` (#455).

## 2026-12-19

### Added

- The properties check reads each Java `.properties` file the way `java.util.Properties.load` does, inside ForePass, for row T19-01. It reports a `\u` escape that makes Java reject the file, a key defined twice, a single `'` that `MessageFormat` drops from a Keycloak message, a locale bundle that lacks keys, and a Keycloak theme whose `parent` or `import` Keycloak cannot resolve, so it cannot load the theme. It knows the themes of Keycloak 26.8.3 and each theme folder of the target. A finding never holds a value. See `docs/forepass/java-properties.md` (#456).
- New settings: `message_format_files` names other bundles that `MessageFormat` reads, and `keycloak_themes` names the Keycloak themes that come from another jar.
- The Cloud Run check reads each Knative `Service` in a `.yaml` file, inside ForePass. It reports a secret in a plain variable, an image without a digest, a missing or default service account, a public service with the invoker check off, and at most one instance. For a Keycloak container, it reports a bootstrap admin, `start-dev`, `hostname-strict` false with no hostname, and a debug root log level. A finding never holds a value. See `docs/forepass/cloud-run.md` (#457).
- The services check reads Java sources, `META-INF/services` files, and `pom.xml` files, inside ForePass. It reports a services line that Java's `ServiceLoader` cannot load or whose class is missing, a Keycloak provider factory that no services file names, two factories of one SPI in one module with the same id, and a dependency on an artifact that the Keycloak server ships, outside the `provided` scope. It knows the 161 factory interfaces and the 35 server artifacts of Keycloak 26.8.3. See `docs/forepass/java-services.md` (#452).
- In an XML file, such as a `pom.xml` or a `.csproj`, the words after the rule of a ForePass comment are its reason, because XML does not allow `--` inside a comment. See `docs/forepass/configuration.md`.
- The Keycloak version check reports a Keycloak version, in a `pom.xml` or a base image tag, behind the latest release of its supported line, or on a line that Keycloak no longer supports. It also reports a provider built against another Keycloak version than its base image. It reads pinned release data, and `scripts/refresh_keycloak_releases.py` refreshes it. See `docs/forepass/keycloak-version.md`.
- The FreeMarker template check reports `?no_esc` without a sanitizer, escaping turned off in a template that writes HTML, and `?interpret`, `?eval`, `?new`, or `?api`. In Keycloak templates it reports a `msg` default that never shows and a message key that no bundle defines. The setting `freemarker_sanitizers` names more sanitizers. See `docs/forepass/freemarker.md`.
- The Dependabot coverage check reports a Maven, Docker, or GitHub Actions folder that the Dependabot file does not watch, and an ecosystem with no entry. See `docs/forepass/dependabot-coverage.md`.
- The services check's scope rule is now a warning only when the build bundles or copies dependencies, and a note otherwise. It now knows Keycloak's own modules by their parent chain, so a group such as `org.keycloak.quickstarts` is checked.

## 2026-12-18

### Added

- Three runners check template files, for row T19-01, and never render a template. The ForePass Jinja check compiles each `.j2`, `.jinja`, and `.jinja2` file with Jinja 3.1.6. A Node check compiles each `.njk`, `.hbs`, and `.ejs` file with Nunjucks 3.2.4, Handlebars 4.7.10, and ejs-lint 2.0.1. djLint 1.54.8 runs its ten template rules that find a defect, such as a block with no end tag or a template tag in an HTML comment. A parser and djLint that report one defect at one line count once. Build the images with `containers/jinja/build.sh`, `containers/template-js/build.sh`, and `containers/djlint/build.sh`. See `docs/forepass/templates-jinja.md`, `templates-nunjucks-handlebars-ejs.md`, and `templates-djlint.md` (#443).
- New settings describe a target's templates. `template_files` gives the engine of a template whose extension names none, such as a Flask template in `templates/*.html`. `template_tags`, `template_filters`, and `template_tests` list the names that the application adds. Any other unknown tag, filter, or test is a warning.
- With `FOREPASS_IMAGE_TESTS=1`, `src/tool/tests/test_template_images.py` runs each template runner with its real image, so a request that an image does not read fails a test.
- djLint settings in `pyproject.toml`, `djlint.toml`, `.djlint.toml`, and `.djlintrc` go through the settings review: ForePass keeps `custom_blocks`, `custom_html`, and pattern rules, and drops `ignore` and the other settings that hide a finding. A `djlint:off` comment is a suppression comment, and a ForePass comment works inside a Jinja, Handlebars, or EJS comment.

### Changed

- The .NET run message names each project whose restore or build did not complete, even when other code gave findings. The .NET page documents that Razor files are checked through the build (#443).
- An accepted risk or a suppression for one tool's finding also covers its twin, another tool's finding of exactly the same issue, so the twin does not fail the run. A group that only merges in the view, such as a template syntax error beside a djLint structure rule, shares neither. One rule that fires twice at one line stays two rows of the merged view. A dclint duplicate port on different host addresses is a note, and two services in profiles that share none are a warning, in dclint and in the Docker Compose port check.

## 2026-12-17

### Added

- A ShellCheck runner checks shell scripts, from a self-built image of ShellCheck 0.12.0. It checks each file named `.sh`, `.bash`, or `.bats`, and each file with a shebang for a shell that ShellCheck supports. It reports each error and warning. 197 checks that find a logic defect, such as a test that is always true, are in category 19. An unused variable is in category 6, so it is a note by default. A Bats `!` that never fails its test is in category 10. The others, such as a syntax error or an unsafe `rm`, are in category 2. Build the image with `containers/shellcheck/build.sh`. See `docs/forepass/shell-shellcheck.md`.
- An actionlint runner checks the GitHub Actions workflows in each `.github/workflows` folder, from a self-built image of actionlint 1.7.12. It also runs ShellCheck on each shell `run:` step and pyflakes on each Python `run:` step. A workflow that does not do what it reads as, such as an `if:` that is always true, is in category 19. Untrusted input in a script and a written password are in category 1. Build the image with `containers/actionlint/build.sh`. See `docs/forepass/ci-actionlint.md`.
- A SQLFluff runner checks each `.sql` file, from the official image of SQLFluff 4.6.0, pinned by digest. Eight rules that find a query that does not do what it reads as, such as `= NULL` or `LIMIT` with no `ORDER BY`, are in category 19. A redundant `DISTINCT` and an unused CTE are notes in category 6. The new setting `sql_dialect`, `postgres` by default, names the dialect of a folder whose SQLFluff settings name none. See `docs/forepass/sql-sqlfluff.md`.
- ForePass applies the settings of a target's tool settings file that describe the target or add checks, and drops the ones that hide findings (decision D36). hadolint uses trusted registries, label rules, and rules raised to an error. ShellCheck uses `shell`, `source-path`, `external-sources`, and `enable`. Ruff checks each folder for the Python version it declares, and reports syntax that version does not have as `ruff.unsupported-syntax`. gitleaks adds the target's own rules. See the settings table in `docs/forepass/configuration.md`.
- A Docker Compose runner validates each Compose project with `docker compose config`, from a self-built image of Docker Compose 5.8.1, and checks the resolved project for two services that publish the same host port (#439). An undefined service or network, a misspelled or repeated key, a duplicate container name, a value of the wrong type, and a variable with no value are in category 19. Build the image with `containers/compose/build.sh`. See `docs/forepass/compose-docker-compose.md`.
- A KICS runner checks the runtime posture of each Compose service with the 21 KICS Docker Compose queries, from the official image of KICS 2.2.3, pinned by digest (#439). New rows T02-17, T08-13, and T16-11 hold them. Its three resource limit queries read only a file with the obsolete `version` key, so the Docker Compose runner also checks each service of the resolved project for a memory, CPU, and process limit, rule `compose.no-resource-limit`. The KICS line of a run names each file that KICS skipped, and why. An unsafe setting that is present, such as `privileged: true` or the Docker socket in a volume, keeps the KICS severity. A setting that is absent is a note, per D39, unless `compose_hardening = "required"`. `# kics-scan` comments are suppression findings, and a target's `kics.config` is never applied. See `docs/forepass/compose-kics.md`.
- A dclint runner checks Compose files for an image with no tag or a moving tag (category 2, row T02-04) and the obsolete `version` key (a note), from the official image of dclint 3.1.0, pinned by digest (#439). It also runs its rules for two services on one host port or with one container name, and a port bound to every host address, which another runner checks too. Its style rules are off. Per D36, ForePass applies the settings of a target's `.dclintrc` in JSON or YAML that turn on a rule or add a prohibited tag, and drops those that hide a finding. The run names each file that dclint could not check. See `docs/forepass/compose-dclint.md`.
- When tools of different origin report one issue, each still runs its check, and the merged view of a run counts the finding once and names each tool, per D40. The Compose, dclint, and KICS findings for a duplicate port, a duplicate container name, a port bound to every address, and a missing resource limit are placed at the same line for this.
- The Docker Compose port check treats `0.0.0.0` as every IPv4 address and `::` as every IPv6 address, so it reports such a port against a service on one address of the same family. A YAML error of a Compose file is rule `compose.yaml-syntax`.
- A plpgsql_check runner checks the body of each PL/pgSQL function and procedure, for an unknown table or column, a missing `RETURN`, unreachable code, an unused variable, and SQL injection in `EXECUTE` (decision D38). It builds the target's schema in a throwaway database in an offline container. The new setting `postgres_image` names the image of your database, and `containers/plpgsql_check/build.sh` adds plpgsql_check 2.12.1 to it. The new setting `sql_schema_order` names a file that lists the schema files in order, and `sql_schema_command` names a command that builds the schema. Both are permissions, so only the target's own `forepass.toml` may set them. See `docs/forepass/sql-plpgsql-check.md`.
- A `.forepassignore` file in any folder of the target lists the paths that a run leaves out, in the syntax of `.gitignore` (decision D37). The new setting `exclude_patterns` takes the same patterns. A pattern leaves out a file that git tracks too. `summary.md` and `run.json` name each `.forepassignore` file and count the paths it leaves out. The ForePass repository uses one to leave out the shared instruction library. See "The scan scope" in `docs/forepass/configuration.md`.
- PyYAML 6.0.4 is a runtime dependency of ForePass. The actionlint image no longer installs it.
- A hadolint runner checks each Dockerfile and Containerfile, from the official image of hadolint 2.16.1, pinned by digest. A Dockerfile that does not do what it reads as, such as a second `CMD`, is in category 19. An unpinned install, a moving tag, or a root user is in category 2. `MAINTAINER` is a note in category 6. A target's `.hadolint.yaml` applies only in its settings that add checks, as the next entry describes. See `docs/forepass/docker-hadolint.md`.
- ForePass uses the runner labels and variables of a target's `.github/actionlint.yaml`, and not its ignore patterns. A config with an ignore pattern is a suppression file note.
- A `# shellcheck disable=` directive is now a suppression comment finding, and a `.shellcheckrc` is a suppression file note. The modes `forepass` and `never` scan a copy of the scripts without the directives, because ShellCheck cannot ignore them.

### Fixed

- A settings file that holds only settings that describe the target, such as a `.shellcheckrc` with `shell=bash`, is no longer reported as an ignore file.
- The Opengrep image no longer installs `curl` with `apt-get` at an unpinned version. It downloads the binary with Python, on the pinned Python base. The .NET image build no longer uses `cd`. hadolint found both.
- The comment at the top of `config/global.toml` now says that a global `request_rate` holds for every target, as `min_tool_age_days` does. It named only `min_tool_age_days` before.

## 2026-12-16

### Changed

- A target's `forepass.toml` now replaces the global value of `budget`, `inline_suppressions`, and `note_categories`. Before, the strictest value of any layer applied. `min_tool_age_days` and `request_rate` still take the strictest value, so a target cannot weaken the seven-day rule.
- Ten Roslynator rules that find a logic defect, such as `RCS1215` for an expression that is always true, moved from category 6 to category 19. Their findings are now warnings, not notes.
- The setting `rule_settings` is no longer accepted. No rule read it, so a value in it had no effect. It returns with the first rule that reads it.
- The new setting `note_categories` decides whether a maintainability (6) or a performance and resource (8) finding is a note. The default, `[6, 8]`, keeps both as notes. A category left out keeps the level of its rule, so a rule of severity `ERROR` fails the run. The setting accepts no other category. `run.json` records it.
- The fingerprints of Bandit, ESLint, Opengrep, .NET, gitleaks, and TruffleHog findings changed once, so that a moved finding keeps its fingerprint. A TruffleHog finding now holds a hash of the secret, because the redacted value that it held is empty for many detectors, such as GitHub. The first run after this change, compared with an earlier run, shows those findings as fixed and new. An accepted-risk entry for one of those findings matches no finding until you replace its fingerprint with the new value from `findings.sarif`.
- An Opengrep finding in the maintainability category (6) or the performance and resource category (8) is now a note, so it never fails a run. The Go pack marks most of its rules as `ERROR`, including the deprecated calls. Findings in the other categories keep the level of their rule. The .NET dispose rules, `CA2000`, `CA2213`, and `CA1001`, are in category 8, so they are now notes, not warnings.

### Fixed

- The setting `output_folder` now places the run. It must be a relative path inside the target, and `--out` still wins over it. A run read no value from it before.
- An output folder inside the target, named by `--out` or `output_folder`, is now left out of the scan. Before, a later run scanned the reports of an earlier one.
- A run now names each set setting that no command reads yet, such as `budget`, in `summary.md` and `run.json`. Such a value changed nothing in silence before.
- ForePass now reads the global and per-folder configuration files, as the documentation described. The global file is `config/global.toml` beside `tools.lock`, and the new option `--global-config <PATH>` reads another file in its place. Each `forepass.toml` in a folder below the target root acts only on its own folder. A file in a folder out of the scan scope, such as one that git ignores, is not read. `run.json` lists each file that a run read. A run read only the per-target file before.
- The setting `exclude_paths` now reaches every runner. It takes path prefixes relative to the target root, such as `"generated/"`, and refuses an absolute path, a path with `..`, and a glob.
- A run now skips the files that the target's `.gitignore` files exclude. A file that git tracks is still scanned. The new setting `scan_ignored_files = true` scans the ignored files too. git runs in the pinned gitleaks image, offline, on a read-only mount. `summary.md` and `run.json` record the scope.
- Bandit no longer reports each `assert` in a test file. The assert test, `B101`, skips test files, and every other test still runs on them.
- TruffleHog and detect-secrets no longer report a connection string whose password is a placeholder, such as `postgres://app:$pg_pass@db/app`. The placeholders are `$VAR`, `${VAR}`, `{{ name }}`, `%s`, `%(name)s`, and `<name>`. A literal password is still reported.
- detect-secrets no longer reports a digest pin, a checksum, or a list of file hashes as a secret. On this repository, its findings fell from 182 to 16. A key must name a hash, so `api_key = "<HEX>"` is still reported.
- A `.gitleaksignore` file in the target no longer hides a gitleaks finding. ForePass applies no tool's ignore file from the target: `.gitleaksignore`, `.semgrepignore`, `.bandit`, `.eslintignore`, or `.secrets.baseline`. Each such file is now a note of rule `forepass.suppression-file`, in category 12. Move its entries to `forepass-risks.toml`.
- A `.bandit` file in the target no longer changes the Bandit scan. Bandit read such a file from anywhere in the target, so it could skip a test, such as `B602` for `shell=True`.
- Opengrep now scans the same files as the other tools. Its own ignore list skipped test folders and scanned build output, and a target's `.semgrepignore` could hide any file.
- A Bandit, ESLint, Opengrep, .NET, or gitleaks finding that moves to another line now shows as updated, not as fixed and new. A code finding's fingerprint holds a hash of its source line, and a gitleaks finding's fingerprint holds a hash of the secret, never the line number.
- Two findings of one rule with the same key in one file, such as one secret in two places, no longer collapse into one finding.
- An Opengrep finding now has the level of its rule. Opengrep leaves the level off each result and puts it on the rule, so each finding read as `warning`, even for a rule of severity `ERROR`. The .NET converter reads the rule level the same way when a result has none.
- The .NET and Opengrep runners now honor a suppression comment in the default mode. Both tools keep a suppressed result in their output with an `inSource` mark, and ForePass reported it anyway. The default mode now drops it, and the modes `forepass` and `never` keep it.
- A run no longer scans the reports of an earlier run in the default output folder, `.forepass/history`.
- Two runs that start in the same second no longer share a run folder. The second run takes the folder name with the suffix `-2`, so the run history stays append-only.
- The secrets runners no longer scan `forepass-risks.toml`, where each fingerprint read as a high-entropy string.

### Added

- The Opengrep rule `forepass.logic.csharp.orderby-discards-sort` finds a second `OrderBy` in C#, which discards the first sort. Roslynator's `RCS1200` checks the same pattern but does not fire on the .NET 10 SDK.
- A new Ruff runner checks Python for 129 logic rules, such as `x == x`, `x is "done"`, a NaN test with `==`, or a closure that does not bind its loop variable. Each finding is in category 19. Build the image with `./containers/ruff/build.sh`. Each `# noqa` or `# ruff:` suppression comment is a category 12 finding, and each `ruff.toml` or `.ruff.toml` is a category 12 note.
- The .NET runner now reports 34 rules that find a likely logic defect in C#, such as a NaN test with `==`, a comparison with itself, or a cast that always fails. Each finding is in category 19 and is a warning. Rebuild the .NET image with `./containers/dotnet/build.sh`.
- The ESLint runner now runs 49 ESLint and typescript-eslint rules that find a likely logic defect, such as `x === NaN`, `typeof x === "strnig"`, or a `for` loop that counts the wrong way. Each finding is in category 19. Rebuild the ESLint image with `./containers/eslint/build.sh`.
- Category 19, "logic correctness", holds likely logic mistakes that a code pattern shows, such as `^` used as a power or a comparison that is always true. Each of the 66 Go rules of the Opengrep pack `dgryski-semgrep-go` now has a category: 21 in category 19, and the others in categories 1, 4, 5, 6, 8, 10, and 11.
- The accepted-risk register, `forepass-risks.toml` in the target root, lists findings that the user decided not to fix. Each entry names a fingerprint, a reason, and a review date. An accepted finding stays in `findings.sarif` with an `external` suppression, does not fail the run, and is left out of the agent brief. After its review date, the finding is active again. `summary.md` lists each accepted finding, each expired entry, and each entry that matches no finding. A JSON Schema defines the register, and the same structure loads from JSON. A new entry, one whose finding the baseline did not accept, appears in `summary.md`, in the run's `diff.md`, and in the output of `forepass diff`.
- Each suppression comment in the target is now a finding of rule `forepass.suppression-comment`, in category 12. ForePass finds the comments of each tool it runs, such as `# nosec`, `eslint-disable`, `gitleaks:allow`, and `#pragma warning disable`, and the ForePass comment `forepass:ignore`. A comment without a reason is a warning, and a comment with a reason is a note. Neither fails a run. A finding names the marker and the place, never the comment text.
- A ForePass comment, `forepass:ignore <RULE> -- <REASON>`, drops the finding of its rule on its line or on the line below, in the modes `always` and `forepass`. A comment without a reason drops nothing, and no comment can hide a suppression comment finding. `summary.md` names each finding that a ForePass comment removed.
- In the modes `forepass` and `never`, each tool ignores its own suppression comments: Bandit `--ignore-nosec`, Opengrep `--disable-nosem`, ESLint `--no-inline-config`, TruffleHog `--no-ignore-tag`, gitleaks `--ignore-gitleaks-allow`, detect-secrets without its allowlist filter, and the .NET results that the source suppressed. In the default mode, ESLint now honors the target's `eslint-disable` comments.
- The setting `inline_suppressions` and the option `--allow-inline-suppressions` choose which comments ForePass honors: `always`, the default, `forepass`, or `never`. The option can tighten the configured mode, never loosen it. `run.json` records the mode.
- Each finding now carries the taxonomy category of its rule. `summary.md` and `report.html` count the findings by category and level, and `findings.sarif` holds the category in the property `forepass/category`. A rule outside the map is counted as uncategorized.
- `forepass diff <PREVIOUS> <CURRENT>` compares two finished runs with no new scan. It writes `diff.md` and `diff.sarif` to a new folder, and it never changes an earlier run. Each finding is new, updated, unchanged, or fixed. An updated finding has the same fingerprint with a changed level, line, or message.
- `diff.md` in each run now names the level, rule, file, line, and tool of each new, updated, fixed, and unchanged finding. It never prints a message. `summary.md` and `report.html` count updated findings.
- Each run writes `run.json`, the run record. It names the start time, the ForePass version, each pinned tool, the target path with its Git commit and branch, the status of each runner, and a sha256 hash of each other file in the run folder. It holds no finding text. The page `docs/forepass/run-outputs.md` describes each field.

## 2026-12-15

### Added

- The root scripts now work. `./build.sh` installs the package into `.venv` with its dev extras, and `./build.sh images` builds each tool image. `./run.sh` starts `forepass` and passes each argument through. `./package.sh` builds the wheel and the source archive into `dist/` and never publishes. `./clean.sh` removes the generated output and keeps `.venv`.
- `./test.sh scripts` runs the BATS tests for the root scripts in a new test image, as a non-root user with no network. Build the image with `containers/test/build.sh`.

### Fixed

- The wheel no longer holds the test folder as a top-level `tests` package.
- A self-built tool image that the user has not built is no longer fetched from a registry. The runtime looked for a missing local tag, such as `forepass/bandit:1.9.4`, on Docker Hub. Anyone who registered that name could have put an image into the scan. ForePass now runs each image without a digest with `--pull never`, and the runner reports a skip with its build hint.

- The .NET runner now reports a resource acquired and never released, through the dispose rules `CA2000`, `CA2213`, and `CA1001`. The rule settings had turned these rules off with their categories. The image now turns on each one by its ID, in `containers/dotnet/forepass.globalconfig`. The image build fails unless each rule fires on a planted leak. Rebuild the image with `containers/dotnet/build.sh`.

## 2026-12-14

### Added

- The .NET runner, a C# code-security analyzer, joins the code track. It runs three analyzer sets inside the target build and reads the diagnostics the compiler emits through its SARIF error log: Security Code Scan, the built-in .NET security rules (such as the `CA3xxx` injection rules and the `CA5xxx` cryptography rules), and Roslynator. It runs from a self-built image (`containers/dotnet`, a pinned .NET 10 SDK with the analyzers pinned by version in `analyzers.props`). Because the analyzers run inside the build, the runner copies the target to a scratch and builds the copy, so the target stays read-only and unchanged, and it deletes the scratch when it finishes. The restore needs the network, so the runner is off by default and runs only when the per-target configuration grants it with `network = { dotnet = "restore" }`; the build then runs offline. A finding's rule is the native analyzer identifier. Roslynator findings are reported at the note level, because they are quality, not security. The converter never reads a code snippet, so no source text reaches a report. The analyzers run inside the target build, so a target can disable a rule; the runner reads the target configuration and reports each disabled security rule as a note, so the report shows every suppression. A target with no .NET project, or one that cannot build on the Linux SDK, is skipped with a clear reason. A doc page describes it.
- The .NET runner also runs the built-in performance rules (the `CA18xx` range, recommended set), for the performance category. They are reported at the note level, so they never fail a run. Design, style, and naming rules stay off.

## 2026-12-13

### Added

- ESLint with the security plugins, a JavaScript and TypeScript code-security runner, joins the code track beside Opengrep. It runs from a self-built image (`containers/eslint`, ESLint 10.16.0 with eslint-plugin-security, eslint-plugin-no-unsanitized, and the TypeScript parser) over the target mounted read-only, offline. ForePass ships its own flat config and runs with config look-up and inline config both disabled, so a target cannot disable a rule through its own config or hide a finding with an `eslint-disable` comment. The parse is non-type-aware, so the scan needs no installed dependencies. The noisy `security/detect-object-injection` rule is off by default. A finding's rule is the ESLint rule identifier. The converter never reads the ESLint `source` field, so no file text reaches a report. A doc page describes it.
- Bandit, a Python code-security runner, joins the code track beside Opengrep. It runs from a self-built image (`containers/bandit`, pinned at version 1.9.4) over the target mounted read-only, offline. A finding's rule is the Bandit test identifier, such as `bandit.B602`. Bandit severity maps to the finding level, and the message records the confidence. The converter never reads Bandit's code field and reports a fixed message for the hardcoded-password tests, so no secret value reaches a report. A doc page describes it.

## 2026-12-12

### Added

- The ForePass Python package skeleton at `src/tool/forepass/`, with a thin command-line entry point `forepass` that registers the code, live, cloud, artifact, explore, diff, tools, and pack commands. Each command reports that it is not implemented yet until its track is built.
- The first pytest suite for the command line. The script `./test.sh` now runs it.
- The output layout for a run: the run and map directories, the report-file names, and a containment guard that refuses any write path outside the one output folder.
- A base error type for ForePass, so the command line reports deliberate failures with a clear message.
- The runner interface: the runner contract, a run result that records whether a tool ran, was skipped, or failed, and a registry that maps each runner name to its runner.
- The `tools.lock` format and its loader. Each entry pins a tool's version, digest, and license class, read from TOML and validated with clear errors.
- The configuration hierarchy: a global file, a per-target file, and per-folder files, merged under a tightens-only rule. Only the per-target file grants a permission, and a global or folder file can only make a setting stricter.

- User documentation in `docs/forepass/`: an overview with install and run steps, and a configuration page covering the three layers, the tightens-only rule, and the settings.
- The `forepass code <FOLDER>` command now runs. It executes the secrets runner (TruffleHog, in a pinned hardened container) and writes `findings.sarif`, `summary.md`, and `not-tested.md`. A doc page describes it.
- The subprocess boundary, the hardened container invocation builder for Docker and Podman, the shared SARIF builder with stable fingerprints, the `tools.lock` entry for TruffleHog, and the run report writer.
- The normalizer: it deduplicates findings, applies suppressions from `forepass.toml`, and labels each finding against a baseline. A second run defaults to comparing against the previous run, so it shows only what is new. New outputs: `diff.md`, the baseline state in `findings.sarif`, and the state and suppression counts in `summary.md`. The `--baseline` option compares against a specific run.
- `agent-brief.md`, the findings grouped by the fix that removes them, and `report.html`, a self-contained page to open in a browser. The `summary.md` now lists the findings as a table, not only counts.
- A second secrets runner, gitleaks, run in the code track alongside TruffleHog, pinned by digest and run offline. It never emits the secret or the match.
- A scan now prints `Running <tool> ...` to standard error as each runner starts, so a long run shows activity instead of looking stuck.
- A third secrets runner, detect-secrets, run from a self-built image. Its Dockerfile and build script are checked in under `containers/detect-secrets/`, so you build the image yourself. The runner skips with a build hint when the image is absent.
- Static analysis with Opengrep, the default static analyzer, run from a self-built image against a bundled rule set in `rules/opengrep/`. The rule set is ForePass-authored GPL rules plus vendored MIT community packs (generic, Go, Java) with attribution. The broad Commons-Clause packs are bring-your-own, not vendored.
- Cross-tool deduplication. When several tools report the same finding at the same file, line, and rule, the summary, diff, agent brief, and HTML report show one entry that names the tools that agreed. The `findings.sarif` keeps every tool's own result.

### Fixed

- The detect-secrets runner no longer stalls on a large repository. It now skips vendored directories, build output, caches, binary assets, and lock files by default, so it reads only first-party source.
- gitleaks and TruffleHog now skip the same vendored and generated paths as detect-secrets, through a generated config mounted read-only, so a scan of a real repository reports only first-party source.

### Changed

- Organized the package: cross-cutting infrastructure under `forepass.core`, and runners under `forepass.runners`, grouped by detection concern. Each tool's output-to-SARIF converter lives beside its runner. Behavior is unchanged.
