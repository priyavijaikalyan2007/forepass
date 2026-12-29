<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: a8ff0787-467a-48d4-82b0-371ae5c4a3b3
Created: 2026
-->

<!-- AGENT: User documentation for the FreeMarker template check and its setting. -->

# FreeMarker templates

ForePass reads each FreeMarker template, `.ftl`, `.ftlh`, or `.ftlx`, as text.
It runs no template. Keycloak themes are FreeMarker templates, so two rules
read Keycloak's message bundles too. A second check parses each template with
FreeMarker itself, in a container. See [The parse](#the-parse).

| Rule | What it finds | Level | Category |
|---|---|---|---|
| `freemarker-template.unsanitized-no-esc` | `?no_esc` on a value that does not come straight from a sanitizer | Warning | 1, row T01-02 |
| `freemarker-template.escaping-off` | `<#noautoesc>`, `auto_esc=false`, or a plain-text output format in a template that writes HTML | Warning | 1, row T01-02 |
| `freemarker-template.dangerous-builtin` | `?interpret`, `?eval`, `?new`, or `?api` | Warning | 1, row T01-27 |
| `freemarker-template.msg-default-never-used` | `msg(...)!` or `msg(...)??` in a Keycloak template | Warning | 19, row T19-01 |
| `freemarker-template.unknown-message-key` | `msg("key")` with a key that no bundle defines, in a Keycloak template | Warning | 19, row T19-01 |
| `freemarker-template.image-alt` | An image without alternative text. See [Accessibility of templates](template-accessibility.md) | Warning | 18, row T18-04 |
| `freemarker-template.form-label` | A form field without a label | Warning | 18, row T18-06 |
| `freemarker.syntax-error` | A template that FreeMarker 2.3.35 cannot parse, in its application's output format | Error | 19, row T19-01 |

The check reads only the FreeMarker code of a template: its interpolations,
such as `${...}`, and its tags, such as `<#if ...>` and `<@macro ...>`. It
skips comments, `<#-- -->` and `[#-- --]`. So the static HTML and the inline
JavaScript of a page, such as `t ? new Date(t) : null`, are not read as
FreeMarker.

## `?no_esc` without a sanitizer

With the HTML output format, FreeMarker escapes each value that a template
writes. `?no_esc` writes a value as it is. When the value holds user input,
the user writes markup into the page, which is cross-site scripting.

The check accepts `?no_esc` straight after a call of a sanitizer, with or
without parentheses around it:

| Expression | Result |
|---|---|
| `${kcSanitize(msg("a"))?no_esc}` | Not reported |
| `${(kcSanitize(x))?no_esc}` | Not reported |
| `${msg("a")?no_esc}` | Reported. A message can hold a parameter, and a realm can override its text |
| `${user.firstName?no_esc}` | Reported |
| `${(a + kcSanitize(x))?no_esc}` | Reported, because `a` is not sanitized |
| `${kcSanitize(x)?upper_case?no_esc}` | Reported, because the last step is not the sanitizer |

Keycloak's `kcSanitize` is always a sanitizer. The setting
`freemarker_sanitizers` names others, such as a function that your
application adds to the data model:

```toml
freemarker_sanitizers = ["sanitizeHtml"]
```

The lists of the global and per-target files join.

## Escaping disabled

These disable escaping in any template:

- `<#noautoesc>`, or `<#noAutoEsc>`, for its block
- `<#ftl auto_esc=false>`, or `autoEsc=false`, for the whole template

In a template that writes HTML, these disable escaping too:

- `<#ftl output_format="plainText">` or `"undefined"`, for the whole template
- an `<#outputformat "plainText">` or `"undefined"` block that writes a value

A block that only captures text with `<#assign name>...</#assign>` writes
nothing. The page escapes the text where it writes it, so the check does not
report that block. Keycloak's own email themes do this.

The `JavaScript`, `JSON`, and `CSS` output formats do not escape either. A
template switches to them on purpose, for a `<script>` or a `<style>` block.
Keycloak's own login themes write their strings there with `?c`, which writes
a quoted JavaScript string. So the check does not report these formats.

A template writes HTML when:

- its name ends in `.ftlh`
- it belongs to a Keycloak theme of type `login`, `account`, `admin`,
  `welcome`, or `common`
- it is in the `html` folder of a Keycloak email theme
- it is in a provider's `theme-resources/templates`, outside its `text` folder

A template in the `text` folder of an email theme writes text, so a plain-text
format is right there. For another `.ftl` file, the output format comes from
the application, so these two rules do not apply.

## Built-ins that run text or reach Java

| Built-in | What it does |
|---|---|
| `?interpret` | Runs a string as a template |
| `?eval` | Runs a string as a FreeMarker expression |
| `?new` | Creates a Java object of a named class. `freemarker.template.utility.Execute` runs a shell command |
| `?api` | Reaches the Java methods of the object behind a value |

FreeMarker's guide counts each among the built-ins that a page template should
not need. Keycloak's class resolver blocks `?new` when a page renders, and
other applications may not. `?eval_json` parses JSON only, so the check does
not report it.

## Keycloak messages

These two rules read Keycloak's `msg` and `advancedMsg`. They apply to a
template of a Keycloak theme, and to a template in a provider's
`theme-resources/templates`. Another application may give `msg` another
meaning.

### A default that never shows

Keycloak's `msg` returns the key itself when no bundle defines it. It never
returns a missing value. `advancedMsg` returns its argument when it is not a
`${key}`. So:

- `${msg("doContinue")!"Continue"}` never shows "Continue". When the key is
  missing, the page shows `doContinue`.
- `<#if msg("doContinue")??>` is always true.

Define the key in the theme's messages instead.

### A key that no bundle defines

The check reads each `msg("key")` whose key is a string literal. A key is
known when one of these defines it:

- a `messages/messages*.properties` file of the template's theme, in any
  locale
- the theme's parent and its import, in turn, from its `theme.properties`
- a provider's `theme-resources/messages/messages*.properties` in the target.
  Keycloak adds those to each theme.
- the `localizationTexts` of a realm in a JSON file of the target, such as a
  realm export. A realm's texts override and add keys.
- the built-in themes of Keycloak 26.8.3, such as `base` and `keycloak.v2`

A template in a provider's `theme-resources/templates` renders in the active
theme of its type. Its email templates sit in `html/` and `text/`, and render
in the email theme. Its other templates render in the login theme. So its keys
may come from Keycloak's `base` theme of that type, or from any theme of that
type in the target.

The check skips a theme whose parent or import it cannot see. Examples are a
theme from another jar, a theme of the setting `keycloak_themes`, and the
admin console's `keycloak.v2` theme. The admin console's keys serve its React code,
so ForePass does not pin them.

A realm can add texts in the admin console, which the target does not hold.
For such a key, accept the finding with a ForePass comment.

### The pinned keys

ForePass carries the keys of Keycloak's built-in themes in
`src/tool/forepass/runners/code_security/keycloak_theme_messages.py`, with the
parent and the import of each theme. To pin another release, a maintainer
unpacks Keycloak's source and runs this from the repository root:

```bash
python3 scripts/refresh_keycloak_theme_messages.py ~/src/keycloak-26.8.3 26.8.3
```

Review the diff, run the tests, and commit it.

The keys of the built-in themes change between releases. Keycloak 26.8.3
adds 30 keys to the `base` login theme that 26.6.4 does not have. So when the target's
`pom.xml` files and base images name Keycloak versions, and none is the pinned
release, a missing key is a note. Its message names the target's versions, and
the runner's note in `summary.md` says so too. The check reads the versions as
the [Keycloak version check](keycloak-version.md) does.

## The parse

The `freemarker` check parses each template with FreeMarker 2.3.35, the
version that Keycloak 26.8.3 uses. A template that does not parse fails when
your application loads it. The finding names the line, the column, and
FreeMarker's own message, such as "You have an unclosed #if".

The parse runs in the image `forepass/freemarker:2.3.35`, with no network and
as a user that is not root. ForePass sends the text of each template in a
request file, and mounts no part of your repository. It deletes the request
after the run. The parse renders no template, and it does not load the
templates that an `<#import>` or `<#include>` names.

### The output format

FreeMarker parses a template in an output format, and the format changes what
parses. `?no_esc` and `<#noautoesc>` parse only in a markup format, such as
HTML. So the parse uses the format that your application sets:

| Template | Format |
|---|---|
| In a Keycloak theme, or in a provider's `theme-resources/templates` | HTML, which Keycloak sets for each template |
| A `.ftlh` file | HTML, from its name |
| A `.ftlx` file | XML, from its name |
| Another `.ftl` file | The setting `freemarker_output_format` |

A Keycloak theme is a folder with a `theme.properties` file, a folder beside
one, or a theme that a jar's `META-INF/keycloak-themes.json` file names. Two
folders of one module can hold one theme, such as `src/main/resources` and
`src/main/resources-community` in Keycloak's own source. They go into one jar,
so the message key rule reads the keys of both. Two modules that each hold a
theme of one name keep their own keys.

FreeMarker reads the format from the file name only when the application sets
its "incompatible improvements" to 2.3.24 or later. Keycloak sets 2.3.32, and
the parse uses that value.

The setting's default, `"auto"`, parses with FreeMarker's own default format,
`undefined`, and then as HTML. A template that parses only as HTML uses a
markup built-in, so its application must set a markup format. The run's note
names those templates. To name your application's format, set:

```toml
freemarker_output_format = "HTML"
```

The setting takes `"auto"`, `"HTML"`, `"XHTML"`, `"XML"`, `"RTF"`,
`"plainText"`, or `"undefined"`.

### Build the image

The image builds on the Temurin 21 image, pinned by digest. FreeMarker comes
from Maven Central. The build checks the jar's SHA-256, and its signature
against Daniel Dekany's key from Apache's FreeMarker `KEYS` file.

```bash
containers/freemarker/build.sh
```

Without the image, the summary says the check skipped, and names the script.

The parser writes a record for each template that it parses, and a finding for
each syntax error. A template with neither counts as not checked. With no
record and no finding at all, the parse did not complete.

## Comments

A FreeMarker comment holds a [ForePass comment](configuration.md#the-forepass-comment).
Put it on the line above the finding:

```ftl
<#-- forepass:ignore freemarker-template.unsanitized-no-esc -- the server builds this link -->
<a href="${url.loginRestartFlowUrl?no_esc}">
```

## What it does not check

- A template that an `<#import>` or `<#include>` names, but no folder holds.
  The parse loads no other template.
- A square-bracket template, `[#if ...]`, whose application sets that syntax
  in its configuration. The parse uses FreeMarker's default angle-bracket
  syntax, so it reads such a template as text, and finds no error in it. A
  template that starts with `[#ftl]` switches the syntax itself, and the parse
  reads it. The same holds for the `[=...]` interpolation syntax.
- A name that the data model of your application does not hold, such as a
  misspelled `realm.nmae`. It fails only when the page renders.
- A value inside a `JavaScript` block that is not written with `?c` or
  `?js_string`
- A key that a template builds at run time, such as `msg(field.label)`
- Velocity templates. See [Velocity templates](velocity.md).

## Run it

```bash
forepass code <FOLDER>
```
