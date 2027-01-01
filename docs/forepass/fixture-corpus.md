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
  services, for a shorter run. A rule whose cases it skips is no gap, and the
  report counts these rules.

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
- `here-ruleid:` and `here-ok:` name their own line. A pattern that spans
  lines can start its match at the annotation above a case. That happens when
  the rule's name holds the pattern's keyword, such as `curl`.

In C#, a line comment inside a documentation comment splits it in two. So a
case inside a documentation comment puts `here-ruleid:` at the end of its own
line.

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
Opengrep runs the rule files that ForePass ships. The .NET image builds a stub
project and lists each rule that the build reports. A build never reports a
rule whose default severity is Hidden, so a table in the image drops such a
rule. The report names each tool whose rules no inventory lists yet.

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

The Python folder covers each rule of Bandit, Ruff, and the Opengrep rules of
ForePass. The TypeScript folder covers each rule that ForePass's ESLint config
enables, and the Opengrep rule for JavaScript. The C# folder covers each rule
that the .NET image enables. These are the SDK's CA rules, Security Code Scan,
and Roslynator. It also covers the Opengrep rule for C#. Each folder covers
ForePass's own two rules, which report a suppression comment and a file that
hides findings.

Four .NET rules cannot fire in the image, so they have exemptions in place of
cases. The C# folder builds with the grant `dotnet = "offline"`, so its run
needs no network.

Each folder plants a secret and a near miss for each secret rule. That covers
each plugin of detect-secrets, each rule of gitleaks, and each TruffleHog
detector name.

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
token one character short. A planted secret of detect-secrets names the same
provider's detector in each other scanner, and that detector must report it
too.

Each secret scanner's own marker, such as `trufflehog:ignore`, sits on a
planted secret that all three scanners report. By default, a tool honors its
own marker. So only that scanner drops the secret, the other two still report
it, and ForePass reports the marker.

gitleaks compiles its default rules into its binary. The command reads them
from the pinned image when it runs, so no rule is copied into ForePass. For
each rule, it draws a value that the rule's pattern matches. It then checks
the whole file with the steps that gitleaks takes: the keyword, the pattern,
the entropy, and each allowlist. The rule must report the planted line and no
other. A rule that asks for a kind of file, such as `nuget.config`, gets a
file of that name, with its case in a comment.

TruffleHog's binary cannot list its detectors. So the corpus holds a table of
them, `corpus/trufflehog-detectors.toml`, with each one's keywords and
patterns. A script derives it from TruffleHog's source at the pinned tag.
The patterns are TruffleHog's, so the table keeps TruffleHog's license, the
GNU Affero General Public License, version 3. The text of that license is
`corpus/trufflehog-detectors.LICENSE.txt`.

TruffleHog checks a value in ways that its patterns do not show, such as a
checksum. So the pinned binary decides which draws hold. The command draws a
line for each detector, and a near miss that breaks each part of its secret.
It scans the draws with the pinned image, with no network and no checks
against a live service. A draw holds when its detector reports the planted
line and no other. The command draws again for each detector that did not
hold, up to eight times, and scans all of them together each time.

Some detectors report a value that is not in the text, such as a URL that they
build from its parts. TruffleHog then names the first line of the file. So
some attempts put the planted line first in a file of its own, and the near
miss in a second file. A scan that reads fewer bytes than the draws hold runs
again. On macOS, a container can see a folder as empty for a moment when it
was deleted and made again at the same path.

A drawn line rarely meets some checks, such as a checksum or a part that must
decode to a known form. For each such detector, a recipe in
`corpus_trufflehog_recipes.py` writes a value in the provider's form. Its near
miss fails one check that the detector's source makes, such as a password of
asterisks. Each recipe still holds only when the pinned binary agrees.

The table counts only when its version is the pinned one, and the image says
so too. For a new version of TruffleHog, check out its source at the new tag,
and run the script again:

```
python3 -I scripts/corpus_trufflehog_table.py --source <checkout> --version <version>
```

The script's help shows how to check out only the folders that it reads.

A planted secret sets off rules beyond its own. The same provider's detector
in each other scanner reports it, and so do rules that report a secret of any
provider, such as Bandit's B105. A detector of the secret's form can report
it too, as TruffleHog's detector of private keys reports a Coinbase key. In a file of planted secrets, a finding of a
secret scanner or of B105 on a line that no case names fails nothing. Each of those rules has
its own cases, and the report counts these findings by rule.

The run reads none of your settings, so each case sees ForePass's defaults.
The command refuses a corpus folder that holds a `forepass.toml`.
