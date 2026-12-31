<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 1a0a99ad-5ec4-42b6-92f9-f1c85e266fe8
Created: 2026
-->

<!-- AGENT: User documentation index for ForePass. Overview, install, and how to run. -->

# ForePass

ForePass is the security pre-pass that runs before the expert pass. It examines
a target and reports defects that a coding agent can act on. A clean run does
not prove that a target is secure. ForePass finds only the defects that its
tools can detect.

ForePass examines four kinds of target:

- A code folder.
- A live URL.
- A cloud account.
- A built package.

ForePass writes only to one output folder. It never changes any other file in
the target, and it never commits.

## State of the build

ForePass is under construction. The command line registers every command, and
each command runs as its track is built. A command that is not built yet prints
a message and exits with status 2.

The `code` command runs today. It runs these tools:

- the secrets runners and the code-security runners
- the logic rules for C#, JavaScript, TypeScript, and Python
- ShellCheck for shell scripts, and actionlint for GitHub Actions workflows
- hadolint for Dockerfiles, and Docker Compose, dclint, and KICS for Compose files
- SQLFluff for SQL, and plpgsql_check for PL/pgSQL functions
- osv-scanner for dependencies with known vulnerabilities, with a network grant
- Dependency-Check as a second opinion on Java dependencies, with its own network
  grant

The `mutate` command runs PIT's mutation tests on Java code, on the whole
target or on a slice of it. See [Mutation testing with PIT](java-pit.md).

The `fuzz` command runs Jazzer on the fuzz tests of Java code, on all of them
or on a slice. See [Fuzz testing with Jazzer](java-jazzer.md).

The `init` command creates ForePass's test VM, where tests may start their own
containers. See [The test VM](test-vm.md).

The `tools check` command reads public services about ForePass's own tools,
such as Ubuntu's archive for the test VM's packages. See
[Checking ForePass's own tools](tools-check.md).

The `diff` command compares two finished runs. This page and the pages below grow as each tool is integrated.

## Documentation

- [Configuration](configuration.md): the three configuration layers and the
  settings they hold.
- [Run outputs](run-outputs.md): the files that each run writes, the run
  record `run.json`, and `forepass diff`.
- [A baseline in an S3 bucket](baseline-aws-cli.md): a baseline that the AWS
  command-line tool reads from a private bucket.
- [A baseline in a GCS bucket](baseline-google-cloud-cli.md): a baseline that
  the Google Cloud command-line tool reads from a private bucket.
- [Accepted risks](accepted-risks.md): the register of findings that you
  decided not to fix, `forepass-risks.toml`.
- [Secrets scanning with TruffleHog](secrets-trufflehog.md): the first runner
  in the code track.
- [Secrets scanning with gitleaks](secrets-gitleaks.md): the second secrets
  runner, run alongside TruffleHog.
- [Secrets scanning with detect-secrets](secrets-detect-secrets.md): the third
  secrets runner, from a self-built image.
- [Static analysis with Opengrep](code-security-opengrep.md): the default static
  analyzer, with a bundled rule set. ForePass's own rules cover Java code and
  Keycloak extensions.
- [Static analysis with Bandit](code-security-bandit.md): the Python
  code-security analyzer, from a self-built image.
- [Logic rules for Python with Ruff](logic-ruff.md): the Python logic
  analyzer, from a self-built image.
- [Shell scripts with ShellCheck](shell-shellcheck.md): the shell script
  analyzer, for logic and other defects, from a self-built image.
- [GitHub Actions workflows with actionlint](ci-actionlint.md): the workflow
  analyzer, for logic defects and script injection, from a self-built image.
- [SQL with SQLFluff](sql-sqlfluff.md): the SQL analyzer, for queries that do
  not do what they read as, from the official image.
- [PL/pgSQL functions with plpgsql_check](sql-plpgsql-check.md): the checker
  of each function body, in a throwaway database built from your schema.
- [Compose files with Docker Compose](compose-docker-compose.md): the
  validator of each Compose project, and a check of host port conflicts, from
  a self-built image.
- [Compose files with dclint](compose-dclint.md): moving image tags and the
  obsolete `version` key, from the official image.
- [Compose files with KICS](compose-kics.md): the runtime posture of each
  Compose service, such as a privileged container or the Docker socket, from
  the official image.
- [Jinja templates](templates-jinja.md): the check that compiles each Jinja
  template without rendering it, from a self-built image.
- [Nunjucks, Handlebars, and EJS templates](templates-nunjucks-handlebars-ejs.md):
  the check that compiles each JavaScript template without rendering it, from a
  self-built image.
- [Templates with djLint](templates-djlint.md): structure defects in Jinja,
  Nunjucks, and Handlebars templates, from a self-built image.
- [Java properties files](java-properties.md): Java properties files, Keycloak
  message bundles, and Keycloak theme files, checked inside ForePass.
- [Cloud Run service files](cloud-run.md): secrets, images, the service
  account, public access, instances, and Keycloak settings in a Cloud Run
  service file, checked inside ForePass.
- [Java services files and Keycloak providers](java-services.md): the
  checks of `META-INF/services` lines, Keycloak factories, and Keycloak
  dependencies, inside ForePass. They read the class files of the Java build
  when it ran.
- [Keycloak versions](keycloak-version.md): a Keycloak version behind its supported release, and a provider built against another version than its base image. ForePass checks them against pinned release data.
- [FreeMarker templates](freemarker.md): disabled escaping, `?no_esc`
  without a sanitizer, dangerous built-ins, and Keycloak message keys,
  checked inside ForePass. A parse with FreeMarker itself finds syntax errors.
- [Velocity templates](velocity.md): macro calls that no template defines,
  `#evaluate` on a value, reflection, and, when you enable it, unescaped
  references in HTML, checked inside ForePass. A parse with Velocity itself
  finds syntax errors.
- [Accessibility of templates](template-accessibility.md): images without
  alternative text and form fields without a label, in FreeMarker and
  Velocity templates
- [Maven build files](maven-build.md): moving versions, plugins without a
  version, plain HTTP, TLS and checksum checks disabled, and build
  extensions, checked inside ForePass.
- [PMD for Java](java-pmd.md): logic defects, swallowed exceptions, unclosed
  resources, concurrency defects, hard-coded crypto keys, and dead code in Java
  source, from a self-built image. It uses the classpath of the Java build when
  it ran.
- [SpotBugs for Java](java-spotbugs.md): null dereferences, concurrency
  defects, and unclosed resources in the classes of the Java build. With Find
  Security Bugs, it finds injection, weak cryptography, and XML external
  entities too. It runs from a self-built image.
- [Error Prone for Java](java-errorprone.md): logic, concurrency,
  maintainability, documentation, and test defects, and deprecated calls, in a
  javac pass over the Java build. It runs from a self-built image.
- [NullAway for Java](java-nullaway.md): null dereferences in code that marks
  which values can be null, in the same pass.
- [Infer for Java](java-infer.md): data races, deadlocks, null dereferences,
  and resource leaks, across methods and modules of the Java build. It runs
  from a self-built image. The setting `infer = false` skips it.
- [Architecture checks for Java](java-architecture.md): layers, forbidden
  dependencies, and cycles between the components that `[architecture]`
  names, with ArchUnit and jdeps.
- [Mutation testing with PIT](java-pit.md): `forepass mutate`, which finds the
  lines whose changes no test catches, one slice of a project at a time.
- [The test VM](test-vm.md): `forepass init`, and a separate VM where PIT's
  tests may start their own containers, such as with Testcontainers.
- [Checking ForePass's own tools](tools-check.md): `forepass tools check`,
  which reports each pin that needs a look.
- [Testing each rule with the fixture corpus](fixture-corpus.md):
  `forepass tools corpus`, which runs each rule against its defective case and
  its clean case.
- [Fuzz testing with Jazzer](java-jazzer.md): `forepass fuzz`, which runs
  each fuzz test of a project for a set time. It reports each crash, hang, and
  bug detector finding.
- [JaCoCo coverage import](java-jacoco.md): the line coverage of each module,
  from the JaCoCo report that the project's own build wrote. A limit setting
  turns low coverage into a finding.
- [The Java build](java-build.md): how ForePass compiles a copy of your Java
  code for the tools that read class files. It uses your build command, or its
  own Maven or Gradle build.
- [Dependencies with osv-scanner](dependencies-osv-scanner.md): dependencies
  with known vulnerabilities, in each ecosystem, from a self-built image. It
  downloads the OSV database only with the grant `osv = "download"`.
- [Dependencies with Dependency-Check](dependencies-dependency-check.md): the
  jars of a Java project, checked against the NVD data, as a second opinion.
  It downloads the data only with the grant `nvd = "download"`.
- [Dependabot coverage](dependabot-coverage.md): manifest folders and
  ecosystems that the Dependabot file does not watch, checked inside ForePass.
- [Dockerfiles with hadolint](docker-hadolint.md): the Dockerfile analyzer,
  for logic and supply-chain defects, from the official image.
- [Static analysis with ESLint](code-security-eslint.md): the JavaScript and
  TypeScript code-security analyzer, from a self-built image.
- [Static analysis with the .NET analyzers](code-security-dotnet.md): the C#
  code-security analyzers, run inside the target build, from a self-built image.

Pages for each tool and each category are added as the tools are integrated.

## Install for development

ForePass is a Python package. The development tools live in a local virtual
environment. `./build.sh` creates it and installs the package with its dev
extras. `./build.sh images` builds the self-built tool images.

Each package that `./build.sh` downloads must be at least seven days old. pip
checks that with `--uploaded-prior-to P7D`, and pip 26.1 is the first to have
it. So when the pip of `.venv` is older, the script first installs the pip of
`pip.txt`, pinned by hash.

```bash
./build.sh
```

## Run the tests

```bash
./test.sh
```

## Run ForePass

The command is `forepass`. Each command names a track or an operation.

```bash
forepass --version
forepass code <FOLDER>        # run the code track against a folder, or --path for a slice
forepass mutate <FOLDER>      # run PIT's mutation tests, or --module and --classes for a slice
forepass fuzz <FOLDER>        # run Jazzer's fuzz tests, or --module and --classes for a slice
forepass diff <PREVIOUS> <CURRENT>
forepass tools check          # check the pinned tools for advisories and new releases
forepass init                 # create the test VM, where a target's tests may start containers
```

These commands are planned, and each one exits with status 2 and a message
for now: `forepass live <URL>`, `forepass cloud`, `forepass artifact`,
`forepass explore`, and `forepass pack`. The live track's option `--profile`
is planned with it.

The `code`, `mutate`, and `fuzz` commands take these options:

| Option | What it does |
|---|---|
| `--out <DIR>` | Writes the run outside the target, in this folder |
| `--baseline <LOCATION>` | Compares with this earlier run, findings file, Git ref, HTTPS address, or bucket |
| `--global-config <PATH>` | Reads this global file in place of `config/global.toml` |
| `--allow-inline-suppressions <MODE>` | Honors fewer suppression comments: `forepass` or `never` |
| `--force-fail-on-findings --finding-level <LEVEL>` | Fails the run on each new finding at `medium` or `low` too. The default level is `high` |
| `--force-success` | Always exits with status 0 |

A level matches the SARIF level of a finding: `high` is error, `medium` is
warning, and `low` is note. `--finding-level medium` without
`--force-fail-on-findings` is a command-line error, and so is
`--force-fail-on-findings` with `--force-success`.

ForePass runs each tool in a container, as the user that runs ForePass. Each
container has a read-only root, no Linux capabilities, no new privileges, and
an init process, which ends a tool that crashes. ForePass refuses to run as
root, or in group 0, since its containers would run as root too. A run as root
stops before it starts a command or writes anything, and exits with status 1.
In a CI job, create a user that is not root and run ForePass as that user.

A scan never pulls an image. A tool's page names the command that pulls or
builds its image. When an image is not on the machine, its check does not
run, the message names that command, and the run exits with status 3.
`run.json` names the image ID of each container that the run started.

A scan never builds an image either. Each `build.sh` labels its image with the
hash of its folder under `containers/`. Before a run uses a self-built image,
ForePass compares that label with the folder that it ships. When the folder
changed since the build, such as a new pin in its Dockerfile, the image may
not be the tool that ForePass pins. Its check then does not run, the message
names the build script, and the run exits with status 3.
By default ForePass writes to `.forepass/history` inside the target.
