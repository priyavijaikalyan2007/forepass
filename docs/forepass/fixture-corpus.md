<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: e161929e-3382-4c89-b924-77045a5b6a2e
Created: 2026
-->

<!-- AGENT: User documentation for `forepass tools corpus`, the fixture corpus runner (#301). -->

# Testing each rule with the fixture corpus

ForePass ships a fixture corpus: a set of code that proves each rule. Each
rule has a defective case, which it must report, and a clean case, which it
must not report. `forepass tools corpus` runs the pinned tools on the corpus
and reports each rule that fails a case or has no case.

```sh
forepass tools corpus --out /tmp/corpus-run
```

The command runs the same containers as `forepass code`, with the same
settings. It copies each language folder of the corpus into the output
folder and runs the code track on the copy. Then it compares the findings with
the cases. It writes nothing outside the output folder, and the folder must be new
or empty.

## Options

- `--out` names the output folder. It is required.
- `--language` runs one language folder, such as `python`. Repeat it to run
  several. The default is each folder.
- `--set full` runs each case, and it is the default. `--set common` skips
  the cases of uncommon providers, such as the secret detectors of rare
  services, for a shorter run.

## How a case is written

A comment above a line marks the line as a case. The comment names the tool
and the rule, in the form that `findings.sarif` uses:

```python
def run(command):
    # ruleid: bandit:bandit.B602
    return subprocess.call(command, shell=True)


def run_list(arguments):
    # ok: bandit:bandit.B602
    return subprocess.call(arguments)
```

- `ruleid:` marks a defective case. The tool must report the rule on the next
  line.
- `ok:` marks a clean case. The tool must not report the rule on the next
  line.
- One comment can name several rules, separated by commas. Several comment
  lines can stand above one line.
- `file-ruleid:` and `file-ok:` name the file itself, for a finding with no
  line. ForePass reports a tool's ignore file this way. The annotation can
  stand anywhere in the file, such as in a string of a JSON file.

The form follows the test comments of Opengrep and Semgrep. It adds the tool's
name, because TruffleHog, gitleaks, and detect-secrets all name their rules
`secret.*`.

A file with `corpus-set: full` in its first 20 lines runs only in the full
set.

## What the report says

The command writes `corpus.md` for people and `corpus.json` for scripts. For
each language folder, the report lists these:

- Each defective case with no finding.
- Each clean case with a finding.
- Each finding on a line that no case names. A case must name each rule that
  its line sets off, so a new finding of a new tool version shows here.
- Each case of a tool that did not run or did not complete.
- For each tool, the rules that it enables with no defective case and with no
  clean case.

A tool's own image lists its rules where it can, so the list follows the
pinned version. Bandit's help names its tests, and ESLint prints the resolved
configuration of ForePass. Ruff runs the rules that ForePass selects, and
Opengrep runs the rule files that ForePass ships. The report names each tool
whose rules no inventory lists yet.

## Exit status

| Status | Meaning |
|---|---|
| 0 | Each case held, and each enabled rule has both cases |
| 1 | A defective case had no finding, a clean case had one, or a finding had no case |
| 2 | The command could not start, such as with no `--out` |
| 3 | A tool did not run, a tool has no inventory, or a rule has no case |

A future `forepass tools upgrade` runs the same check with a candidate
`tools.lock` before it proposes a new version.

## Coverage today

The corpus is new. The Python folder covers each rule of Bandit, Ruff, and the
Opengrep rules of ForePass. It also covers ForePass's own two rules, which
report a suppression comment and a file that hides findings. Each plugin of
detect-secrets has a planted secret, and so do some detectors of gitleaks and
TruffleHog. The cases for each other detector of gitleaks and TruffleHog, and
for C# and TypeScript, follow. Until then, the command exits with status 3 and
lists each rule that has no case.

## Exemptions

Some rules cannot fire in the pinned version of their tool, so no defective
case can prove them. `corpus/exemptions.toml` names each such rule, with the
tool version and how the rule was tested. An exemption holds only while
`tools.lock` pins that version. After an upgrade, the rule shows as a gap
again, so the corpus checks it again. The report lists each exemption and its
reason.

Some cases cannot live in a file of the repository, such as a Trojan Source
case, which needs a character that turns text around. The command writes each
such case into its copy of the corpus, under `generated/`.

## Planted secrets

A secret case needs a value in a provider's format, and GitHub's push
protection refuses such a value in a commit. So the command builds each value
when it runs, from a generator seeded by the rule's name. Each run writes the
same values, and no service issued any of them. The run grants no network, so
no scanner sends a value to a live service.

Each detector gets a file with a planted secret and a near miss, such as a
token one character short. A planted secret often sets off the same
provider's detector in another scanner, and the file names that detector too.

A few rules report a secret of any provider: detect-secrets' high-entropy
strings and secret keyword, gitleaks' `generic-api-key`, and Bandit's B105.
In a file of planted secrets, a finding of such a rule on a line that no case
names fails nothing. The report counts these findings by rule.

The run reads none of your settings, so each case sees ForePass's defaults.
The command refuses a corpus folder that holds a `forepass.toml`.
