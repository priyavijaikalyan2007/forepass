<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 328b7148-d193-46cb-8e28-10a95297e3e1
Created: 2026
-->

<!-- AGENT: User documentation for the accessibility checks of the FreeMarker and Velocity template checks. -->

# Accessibility of FreeMarker and Velocity templates

The FreeMarker and Velocity template checks read the HTML of each template for
two accessibility failures. An image without alternative text and a form field
without a label stop a screen reader from telling its user what is there.

| Rule | What it finds | Level | Category |
|---|---|---|---|
| `freemarker-template.image-alt` | An image without alternative text | Warning | 18, row T18-04 |
| `freemarker-template.form-label` | A form field without a label | Warning | 18, row T18-06 |
| `velocity-template.image-alt` | An image without alternative text | Warning | 18, row T18-04 |
| `velocity-template.form-label` | A form field without a label | Warning | 18, row T18-06 |

Both checks run by default. They read the template text, and run no template.
The setting `template_accessibility = false` skips them, and the report says
so.

## What passes

The checks follow the rules of axe-core 4.14.1, a browser accessibility
engine. A finding is a tag that axe-core fails as written. A tag without a
finding can still fail in a browser. Its label can be empty, its
`aria-labelledby` can name no element, or a script can change it.

An `img` passes with any of these:

- An `alt` attribute, even an empty one. Use `alt=""` for an image that only
  decorates the page. An `alt` of only spaces fails.
- `aria-label`, `aria-labelledby`, or a `title` that is not empty
- The role `none` or `presentation`

An `input` of type `image`, and an `area` with `href`, need alternative text
that is not empty.

An `input`, a `textarea`, or a `select` passes with any of these:

- A `label` that wraps it
- A `label` whose `for` equals the field's `id`
- `aria-label`, `aria-labelledby`, or a `title` that is not empty
- The role `none` or `presentation`
- A `placeholder` that is not empty, for an `input` or a `textarea`

An `input` of type `hidden`, `image`, `button`, `submit`, or `reset` needs no
label. An element with `aria-hidden="true"`, `hidden`, or an inline
`display: none` is skipped.

A label in a table cell beside its field does not label it. This is the most
common failure:

```html
<td><label>${msg("username")}</label></td>
<td><input id="username" name="username"></td>
```

Give the label `for="username"`, or move the field into the label.

## Template code in a tag

The check steps over interpolations, directives, macro calls, and comments.
A `for` matches an `id` by its text, so `<label for="${name}">` labels
`<input id="${name}">`.

A tag that template code changes gives no finding, since the check cannot
tell which attributes the page gets. These are some examples:

```html
<input <#if required>required</#if> name="user">
<input ${attributes} name="user">
<input #if($required)required#end name="user">
<input type="radio" name="scope" #checked("scope" "root")/>
```

## Which templates it reads

The FreeMarker check skips a template that writes no HTML. Examples are a
`.ftlx` file and a Keycloak email template in `text/`. The Velocity check reads
each `.vm` template, since a template without HTML tags gives no finding.

## What it does not check

- Whether the alternative text or the label is useful. No tool can judge that,
  so a run without findings is weak evidence of accessible pages.
- A label in another template than its field. A macro that writes the label
  in another file, such as Keycloak's `<@field.group>`, gives a finding for a
  field that the page labels. Hide it with a ForePass comment.
- A page that a script changes after it loads
- Other accessibility rules, such as color contrast or the order of headings.
  A planned check of the live track will run axe-core on the rendered pages.
- Jinja, Nunjucks, Handlebars, and plain HTML files

## Hide a finding

To hide a rule, add a `[[suppressions]]` entry that names it, as the page
[Configuration](configuration.md) describes. To hide one finding, put a
[ForePass comment](configuration.md#the-forepass-comment) on the line above
it:

```html
<#-- forepass:ignore freemarker-template.image-alt -- the image is a tracking pixel -->
<img src="${pixelUrl}">
```

In a Velocity template, the comment starts with `##`.

## Run it

```bash
forepass code <FOLDER>
```
