<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 0597cf08-0fdd-46bc-ab42-a97051c1a0c1
Created: 2026
-->

<!-- AGENT: User documentation for the Nunjucks, Handlebars, and EJS template check. -->

# Nunjucks, Handlebars, and EJS templates

A template defect shows when the page renders, not when the code builds. The
ForePass check of JavaScript templates compiles each template with the tool of
its engine, and never renders it. So no template code runs.

| Engine | Files | Tool | Rule | Level |
|---|---|---|---|---|
| Nunjucks | `.njk` | Nunjucks 3.2.4, the version that Eleventy 3.1.6 installs | `nunjucks.syntax-error`: a template that does not compile, such as an unclosed block, crossed blocks, or `=` in place of `==` | Error |
| Nunjucks | `.njk` | Nunjucks 3.2.4 | `nunjucks.unknown-tag`: a tag that neither Nunjucks nor the setting `template_tags` knows | Warning |
| Nunjucks | `.njk` | Nunjucks 3.2.4 | `nunjucks.unknown-filter`: a filter that neither Nunjucks nor the setting `template_filters` knows | Warning |
| Handlebars | `.hbs`, `.handlebars` | Handlebars 4.7.10 | `handlebars.syntax-error`: a template that does not compile, such as an unclosed block, crossed blocks, or an unclosed `{{ }}` | Error |
| EJS | `.ejs` | ejs-lint 2.0.1 | `ejs-lint.syntax-error`: an unclosed `<% %>` tag, or JavaScript in a tag that does not parse | Error |

Each finding is in category 19, row T19-01, and names its own tool. Each tool
stops at the first error in a file, so the check reports one syntax error a
file.

A Handlebars error quotes the source line. The finding omits that, so no
template text reaches a report.

## Which files

ForePass checks each file with an extension in the table. A template with
another extension needs the setting `template_files`. For example, an Eleventy
site that sets `htmlTemplateEngine: "njk"` runs its `.html` files through
Nunjucks:

```toml
template_files = [
  { glob = "src/**/*.html", engine = "nunjucks" },
  { glob = "views/*.html", engine = "handlebars" },
]
```

Name only the files that the application runs through the engine. Eleventy
can turn the engine off for Markdown, with `markdownTemplateEngine: false`, so
that an article can show `{{ }}` in a code sample. Such a file is not a
template, and checking it as one gives false errors.

In a glob, `*` matches within one folder, and `**` matches any number of
folders. The engines are `jinja`, `nunjucks`, `handlebars`, and `ejs`.

The checker writes a record for each template that it reads. A template with
no record and no finding counts as not checked, and `not-tested.md` names it.
With no record at all, the check did not complete.

## Tags and filters that the application adds

Eleventy and other tools add their own tags and filters, such as a shortcode
`{% image %}` or a filter `readableDate`. Nunjucks does not know them, so the
check reports each one as a warning, once in each file. Then it accepts the
name and compiles again, so a defect after it still shows. List the names that
the application adds:

```toml
template_tags = ["image"]
template_filters = ["readableDate", "htmlDateString"]
```

A tag has an end tag when the file holds `end<name>`. For example,
`{% markdown %}...{% endmarkdown %}` is a pair, so the check also checks the
body.

Nunjucks checks a filter only when the template renders. So the check reads
each filter name from the parsed template, and compares it with the filters of
Nunjucks and the setting.

## What it does not find

- A missing variable, partial, or helper. Handlebars checks a helper only when
  the template renders, with the helpers the application registers.
- JavaScript in an EJS tag that parses but does the wrong thing, such as
  `a == a`. ejs-lint checks only that it parses.
- A defect after the first syntax error of a file.

[djLint](templates-djlint.md) checks Nunjucks and Handlebars templates too, for
structure defects. When djLint and a parser report one defect at one line, the
merged view of the run counts it once and names both tools.

## The image

ForePass builds the image from `containers/template-js/Dockerfile`:

```bash
containers/template-js/build.sh
```

The base image is pinned by digest, and `package-lock.json` pins every package. Each locked version is at least seven days old, and the build runs no package's install script.
fastq 1.20.5, a dependency of ejs-lint, is newer than seven days, so an
override keeps 1.20.3.

The check gets the text of each template in its request, and the container
mounts no file of the target. ForePass deletes the request after the run, so
no template text stays in the output folder. The container runs offline, with a
read-only file system, as your user, never as root.

ejs-lint checks the JavaScript of a template with `eval`, after a `throw`
statement. JavaScript parses the whole text first and then throws at once, so
none of the template's JavaScript runs.

## Comments

These tools have no suppression comment. A
[ForePass comment](configuration.md#the-forepass-comment) works in a template
comment, on the line above or at the end of the line:

```handlebars
{{!-- forepass:ignore handlebars.syntax-error -- a partial that a build step completes --}}
```

## Run it

```bash
forepass code <FOLDER>
```

The check is part of the code track. Accept a finding in the
[accepted-risk register](accepted-risks.md).
