<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: a7856b29-e732-4ce4-b92a-09eda20ff9d4
Created: 2026
-->

<!-- AGENT: User documentation for the Jinja template check. -->

# Jinja templates

A template defect shows when the page renders, not when the code builds. The
ForePass Jinja check compiles each Jinja template with Jinja 3.1.6, the way the
application would load it, and never renders it. So no template code runs.

| Rule | What it finds | Level |
|---|---|---|
| `jinja.syntax-error` | A template that does not compile. Examples are an unclosed block, crossed blocks, and `=` in place of `==`. Others are a block name used twice, and an `endif` with no `if` | Error |
| `jinja.unknown-tag` | A tag that neither Jinja nor the setting `template_tags` knows | Warning |
| `jinja.unknown-filter` | A filter that neither Jinja nor the setting `template_filters` knows | Warning |
| `jinja.unknown-test` | A test after `is` that neither Jinja nor the setting `template_tests` knows | Warning |

Each finding is in category 19, row T19-01. Jinja stops at the first error in
a file, so the check reports one syntax error a file. The finding names the
line where Jinja stopped.

Jinja checks a filter or test inside an `if` only when the template renders.
So the check reads each filter and test name from the parsed template, and
finds a misspelled name in any branch.

## Which files

ForePass checks each file that ends in `.j2`, `.jinja`, or `.jinja2`. A
template with another extension, such as a Flask template in
`templates/*.html`, needs the setting `template_files`:

```toml
template_files = [{ glob = "templates/**/*.html", engine = "jinja" }]
```

In a glob, `*` matches within one folder, and `**` matches any number of
folders. An entry wins over the extension, so it can also give a file another
engine. ForePass omits the folders it always omits, such as
`node_modules`, and the paths of the [scan scope](configuration.md#the-scan-scope).

The checker writes a record for each template that it reads. A template with
no record and no finding counts as not checked, and `not-tested.md` names it.
With no record at all, the check did not complete.

## Tags and filters that the application adds

An application adds its own tags, filters, and tests, such as Ansible's
`regex_replace` filter. Jinja does not know them, so the check reports each one
as a warning, once in each file. Then it accepts the name and compiles again,
so a defect after it still shows. List the names that the application adds:

```toml
template_tags = ["cache"]
template_filters = ["regex_replace", "to_nice_yaml"]
template_tests = ["even_number"]
```

A name is a letter or an underscore, then letters, digits, or underscores. The
lists join across the layers of the [configuration](configuration.md), so a
global file can list the names of a framework you use everywhere.

A tag has an end tag when the file holds `end<name>`. For example,
`{% cache %}...{% endcache %}` is a pair, so the check also checks the body.

The check knows the tags of the extensions that ship with Jinja: `trans` of
i18n, `do`, `break` and `continue` of loopcontrols, and `debug`.

## What it does not find

- A missing variable, or a missing template in `extends` or `include`. The
  check compiles one file at a time, with no data.
- A defect after the first syntax error of a file. Fix that error, and the next
  run shows the next one.
- An unknown filter in a file that does not parse. Jinja checks filters after
  it parses the file.

[djLint](templates-djlint.md) checks Jinja templates too, for structure
defects. When djLint and Jinja report one defect at one line, the merged view
of the run counts it once and names both tools. They often stop at different
lines for one defect: djLint at the tag that is not closed, and Jinja where it
noticed. Then each tool's finding shows.

## The image

ForePass builds the image from `containers/jinja/Dockerfile`:

```bash
containers/jinja/build.sh
```

The base image is pinned by digest. Jinja 3.1.6 and MarkupSafe 3.0.4 are
pinned by exact version. The ForePass check script lives in the image. The
container runs offline, with a read-only file system, as your user, never as
root. It sees only a scratch copy of the templates, which ForePass deletes after
the run.

## Comments

Jinja has no suppression comment of its own. A
[ForePass comment](configuration.md#the-forepass-comment) in a Jinja comment
works, on the line above or at the end of the line:

```jinja
{# forepass:ignore jinja.unknown-filter -- the application adds shout #}
<p>{{ name | shout }}</p>
```

## Run it

```bash
forepass code <FOLDER>
```

The Jinja check is part of the code track. Accept a finding in the
[accepted-risk register](accepted-risks.md).
