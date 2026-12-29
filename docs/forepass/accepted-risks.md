<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 0887e565-a4e7-403e-8c7c-2cec0b09166e
Created: 2026
-->

<!-- AGENT: User documentation for the accepted-risk register, forepass-risks.toml. -->

# The accepted-risk register

The accepted-risk register lists the findings that you decided not to fix. Each
entry gives a reason and a date to review the decision again. The register is
separate from the suppression list in `forepass.toml`:

- A suppression drops known noise, such as a rule that does not fit the target.
- An accepted risk records a real finding that you chose to keep for now.

## The file

The register is the file `forepass-risks.toml` in the root of the target.
ForePass reads it and never writes it.

```toml
[[risk]]
fingerprint = "3f9c2a7d0b1e4c68a5d2f7e9b0c1d3a4e5f60718293a4b5c6d7e8f9a0b1c2d3e"
reason = "The command comes from a fixed list, so no input reaches the shell."
review_date = 2027-03-01
```

Each `[[risk]]` entry needs three fields:

| Field | Content |
|---|---|
| `fingerprint` | The ForePass fingerprint of the finding, 64 hexadecimal characters |
| `reason` | Why you accept the risk. It cannot be empty |
| `review_date` | The date to review the entry, such as `2027-03-01`. A date with a time is refused |

ForePass refuses a register that has one of these faults:

- a missing field or an empty reason
- a date that is not a date
- a fingerprint that is not 64 hexadecimal characters, or that appears twice
- an unknown key

The error names the entry.

## Find the fingerprint of a finding

Each result in `findings.sarif` carries its fingerprint in the field
`partialFingerprints`, under the key `forepass/v1`. For example, this command
lists the rule, the file, and the fingerprint of each finding:

```bash
jq -r '.runs[].results[] | [.ruleId, .locations[0].physicalLocation.artifactLocation.uri,
  .partialFingerprints["forepass/v1"]] | @tsv' findings.sarif
```

## What an accepted finding does

- It stays in `findings.sarif`, with a SARIF suppression of kind `external` and
  status `accepted`. The suppression carries the reason and the review date.
- It does not fail the run.
- The agent brief omits it, so a coding agent does not try to fix it.
- `summary.md` lists it in the section "Accepted risks", with its reason, its
  review date, and whether the entry is new since the baseline.

Two tools can report one issue at one file and one line, such as Docker
Compose and dclint for a duplicate port. The merged view counts it once. Two rules are twins when they report exactly one issue. For twins, an entry for either tool's finding accepts both findings. So the other tool's finding does not fail the run.

An entry accepts only the twin of its own finding. Say that one tool reports
two results of a rule at one line, and its twin reports one. They pair in
order, as the merged view pairs them. The extra result is its own issue, so it stays
active and can fail the run.

`summary.md` lists each one under the same entry, and only the original counts
as new. Decision D40 lists the rules of such pairs.

A second finding of the same tool at the same line is its own issue. A template syntax error beside a djLint structure rule is also its own issue. In these cases, an entry accepts only its own finding.

An entry is new when the baseline did not accept its finding. The section
"Accepted risks" counts the new entries, one for each entry, even when it
accepts a twin too. `diff.md`, in a run and from
`forepass diff`, lists them under "Newly accepted risks". A new entry is a new
way to keep a finding out of the failures, so each report names it.

## After the review date

An entry is valid up to and including its review date. ForePass compares the review date with the date of the run in Coordinated Universal Time (UTC). So, west of Greenwich, an entry can expire a few hours before your local day ends. After the
review date, the entry is expired.

Its finding is active again. A high
finding whose entry has expired fails each run, until you fix it or give the
entry a new review date. `summary.md` lists each expired entry, so you can
review it.

When you remove an entry, its finding is active again too. A high finding then
fails the run where its acceptance ended. A later run has no record that the
finding was accepted, so it treats the finding as an existing one.

`diff.md` lists each finding whose acceptance ended under "Acceptance ended",
whether its entry expired or you removed it.

`summary.md` also lists each entry that matches no finding in the run. Such an
entry usually means that the finding is fixed, so you can remove the entry.
An entry also matches no finding after a ForePass change to a fingerprint, as
the changelog records. Then copy the new fingerprint from `findings.sarif`.

## The JSON form

A JSON Schema defines the register. The package holds it as
`forepass/schemas/forepass-risks.schema.json`. The same structure can come
from a JSON document, such as one from a backend, and ForePass applies the same
checks to it. In JSON, the review date is a string:

```json
{
  "risk": [
    {
      "fingerprint": "3f9c2a7d0b1e4c68a5d2f7e9b0c1d3a4e5f60718293a4b5c6d7e8f9a0b1c2d3e",
      "reason": "The command comes from a fixed list, so no input reaches the shell.",
      "review_date": "2027-03-01"
    }
  ]
}
```
