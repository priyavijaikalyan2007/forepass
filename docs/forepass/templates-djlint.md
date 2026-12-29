<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: c32e5480-af53-4b7c-be19-a728d175411c
Created: 2026
-->

<!-- AGENT: User documentation for the djLint template runner. -->

# Templates with djLint

djLint is a linter for HTML templates. ForePass runs djLint 1.54.8 on Jinja,
Nunjucks, and Handlebars templates, with only its template rules that find a
defect:

| Rule | What it finds | Level |
|---|---|---|
| `djlint.T027` | An unclosed string in a template tag | Error |
| `djlint.T034` | `}%` in place of `%}` | Error |
| `djlint.T038` | A block tag with no end tag | Error |
| `djlint.T039` | An unclosed template tag | Error |
| `djlint.T040` | An empty template name in `extends` or `include` | Error |
| `djlint.T043` | A block name used twice in one template | Error |
| `djlint.T044` | A statement keyword in an output tag, such as `{{ if x }}` | Error |
| `djlint.T041` | `extends` after other content | Warning |
| `djlint.T042` | Content outside a block in a template that extends another, which never renders | Warning |
| `djlint.T045` | A template tag in an HTML comment, which still runs | Warning |

Each finding is in category 19, row T19-01. djLint's other rules are about
style, such as spacing and quotes, and do not run. The djLint profile of each
file follows its engine, from its extension or the setting `template_files`,
as on the [Jinja page](templates-jinja.md#which-files).

Four of these rules find defects that no parser finds: T040, T041, T042, and
T045. djLint does not parse expressions, so it misses `=` in place of `==` and an
unknown filter. The parsers find those. So ForePass runs both, per decision
D40. When djLint and a parser report one defect at one line, the merged view of
the run counts it once and names both tools.

djLint's checker writes a record for each template that it reads. A template
with no record and no finding counts as not checked, and `not-tested.md` names
it. With no record at all, the check did not complete.

## Settings

djLint reads its settings from `pyproject.toml` under `[tool.djlint]`, `djlint.toml`, `.djlint.toml`, or `.djlintrc`. It looks in the folder of a template, and in each folder above it, up to the target root. Per decision D36, ForePass keeps the
settings that describe your templates:

- `custom_blocks` and `custom_html`, which name your own tags.
- The rules of `.djlint_rules.yaml` that are patterns. A custom rule's finding
  is a warning in category 12, as a rule of your own guide.

ForePass drops the settings that hide findings, and names them in the run
message: `ignore`, `per-file-ignores`, `exclude`, `extend_exclude`,
`require_pragma`, `ignore_blocks`, and `use_gitignore`. The other settings are
about style, which ForePass does not check.

A custom rule with a `python_module` runs code from the target. ForePass never
runs code from a target, so it never loads such a rule, and the run message
names it.

## Comments

djLint turns its checks off between `djlint:off` and `djlint:on`, in a comment
of any form: `{# djlint:off #}`, `<!-- djlint:off -->`,
`{% comment %} djlint:off {% endcomment %}`, `{{!-- djlint:off --}}`, or
`{{ /* djlint:off */ }}`. A comment can name rules, such as
`<!-- djlint:off H021,T038 -->`. It has no place for a reason.

In every mode, ForePass reports each such comment as a
[suppression comment](configuration.md#suppression-comments-in-the-target).
djLint has no option to ignore its comments, so in the modes `forepass` and
`never`, the check reads each template without them.

## The image

ForePass builds the image from `containers/djlint/Dockerfile`:

```bash
containers/djlint/build.sh
```

The base image is pinned by digest, and `requirements.txt` pins every package
by exact version. The image pins PyYAML 6.0.5, which fixes CVE-2026-142207.
The ForePass wrapper in the image runs djLint through its Python
interface.

The container runs offline, with a read-only file system, as your user, never
as root. It sees a scratch copy of the templates and of the djLint settings
files above them, which ForePass deletes after the run. The copy holds a `.git`
folder at its root, so djLint never looks for settings above it.

## Run it

```bash
forepass code <FOLDER>
```

djLint is part of the code track. Accept a finding in the
[accepted-risk register](accepted-risks.md).
