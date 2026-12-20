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
a message and exits with status 2. The `code` command runs today. It runs the
secrets runners, the code-security runners, the logic rules for C#,
JavaScript, TypeScript, and Python, ShellCheck for shell scripts,
actionlint for GitHub Actions workflows, hadolint for Dockerfiles, Docker
Compose, dclint, and KICS for Compose files, SQLFluff
for SQL, and plpgsql_check for PL/pgSQL functions. The `diff` command compares two
finished runs. This page and the pages below grow as each tool is integrated.

## Documentation

- [Configuration](configuration.md): the three configuration layers and the
  settings they hold.
- [Run outputs](run-outputs.md): the files that each run writes, the run
  record `run.json`, and `forepass diff`.
- [Accepted risks](accepted-risks.md): the register of findings that you
  decided not to fix, `forepass-risks.toml`.
- [Secrets scanning with TruffleHog](secrets-trufflehog.md): the first runner
  in the code track.
- [Secrets scanning with gitleaks](secrets-gitleaks.md): the second secrets
  runner, run alongside TruffleHog.
- [Secrets scanning with detect-secrets](secrets-detect-secrets.md): the third
  secrets runner, from a self-built image.
- [Static analysis with Opengrep](code-security-opengrep.md): the default static
  analyzer, with a bundled rule set.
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
- [Java services files and Keycloak providers](java-services.md):
  `META-INF/services` lines that do not load, classes that do not implement
  their service, Keycloak factories with no line or a shared id, and Keycloak
  dependencies outside the `provided` scope, checked inside ForePass with the
  class files of the Java build.
- [Keycloak versions](keycloak-version.md): a Keycloak version behind its
  supported release, and a provider built against another version than its
  base image, checked inside ForePass against pinned release data.
- [FreeMarker templates](freemarker.md): escaping turned off, `?no_esc`
  without a sanitizer, dangerous built-ins, and Keycloak message keys,
  checked inside ForePass, and a parse with FreeMarker itself.
- [Velocity templates](velocity.md): macro calls that no template defines,
  `#evaluate` on a value, reflection, and, when you turn it on, unescaped
  references in HTML, checked inside ForePass.
- [Maven build files](maven-build.md): moving versions, plugins without a
  version, plain HTTP, TLS and checksum checks turned off, and build
  extensions, checked inside ForePass.
- [The Java build](java-build.md): how ForePass compiles a copy of your Java
  code for the tools that read class files, with your own build command or
  its own Maven build.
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
forepass code <FOLDER>        # run the code track against a folder
forepass live <URL> --profile read-only
forepass cloud gcp:<PROJECT_OR_ORG>
forepass artifact <PACKAGE>
forepass diff <PREVIOUS> <CURRENT>
```

The common options are `--out <DIR>`, `--baseline <LOCATION>`, and `--profile`.
By default ForePass writes to `.forepass/history` inside the target.
