<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: c110b475-f94d-4743-960a-4860307e9247
Created: 2026
-->

<!-- AGENT: User documentation for the Java properties check. -->

# Java properties files

A defect in a properties file shows only when the application reads it. Java
can reject the file, ignore a key, or garble a message. The ForePass properties
check reads each `.properties` file the way `java.util.Properties.load` does,
inside ForePass. It runs no tool and no container.

| Rule | What it finds | Level |
|---|---|---|
| `java-properties.malformed-unicode-escape` | A `\u` escape without four hex digits. Java rejects the whole file, so none of its keys load | Error |
| `java-properties.duplicate-key` | A key defined twice in one file. Java keeps the last value, so the first never applies | Warning |
| `java-properties.messageformat-quote` | A single `'` in a message bundle. `MessageFormat` drops it, so `don't` shows as `dont` | Warning |
| `java-properties.missing-translation` | A locale bundle that lacks keys of the default bundle | Note |
| `java-properties.unknown-theme` | A Keycloak `theme.properties` whose `parent` or `import` Keycloak cannot resolve. Keycloak then cannot load the theme | Warning |

Each finding is in category 19, row T19-01. A properties file can hold a
password, so a finding names the key and the line, never a value.

## Quotes in messages

`java.text.MessageFormat` reads `'` as the start of quoted text. Keycloak
formats each message of a theme with it, so a single quote disappears:

| In the bundle | On the page |
|---|---|
| `Don't go` | `Dont go` |
| `Don''t go` | `Don't go` |
| `Use '{0}' as is` | `Use {0} as is` |

Write `''` for one quote. A quote around `{` or `}`, as in `'{0}'`, quotes
the brace on purpose, so the check does not report it.

## Which files

The check reads each file that ends in `.properties`. It leaves out the folders
it always leaves out, such as `target` and `node_modules`, and the paths of the
[scan scope](configuration.md#the-scan-scope).

The quote and translation checks read message bundles only. A message bundle
is a `messages*.properties` file in the `messages` folder of a Keycloak theme.
The section [Keycloak themes](#keycloak-themes) says how the check finds a
theme. The theme types are `login`, `account`, `admin`, `email`, `welcome`, and
`common`.

Another application may format its own bundles with `MessageFormat`. Name them
with the setting `message_format_files`:

```toml
message_format_files = ["src/main/resources/i18n/*.properties"]
```

In a glob, `*` matches within one folder, and `**` matches any number of
folders. The lists join across the layers of the
[configuration](configuration.md).

## Translations

In one folder, `messages_de.properties` and `messages_pt_BR.properties` are
locale bundles of `messages`. The default bundle is `messages.properties`, or
`messages_en.properties` when there is none. The check reports each locale
bundle that lacks keys of the default, once a file, and names up to five of
them. A note never fails a run.

## Keycloak themes

A theme's `parent` names one theme of the same type. Its `import` names one
type and one theme, such as `common/keycloak`. Keycloak 26.8.3 reads both
this way:

- It looks up the exact value, so a space at the end is part of the name.
- An empty `parent` names a theme with no name.
- It splits `import` at each `/` and takes the first two parts. So `import`
  holds one theme, and a list such as `common/a,common/b` names no theme.
- When the type of an `import` is missing or unknown, Keycloak fails with an
  error when it loads the theme.
- When it cannot find a parent or an imported theme, Keycloak logs a warning,
  cannot load the theme, and uses its default theme in its place.

The check finds each of these. It knows the themes of Keycloak 26.8.3, from
Keycloak's own `keycloak-themes.json` files:

| Type | Themes |
|---|---|
| `login` | `base`, `keycloak`, `keycloak.v2` |
| `account` | `base`, `keycloak.v3` |
| `admin` | `base`, `keycloak.v2` |
| `email` | `base`, `keycloak` |
| `welcome` | `keycloak` |
| `common` | `keycloak` |

It also knows each theme in the target, as Keycloak finds them:

- A folder `<name>/<type>/` with a `theme.properties` file.
- Each other `<name>/<type>/` folder beside it, with or without a
  `theme.properties` file, such as a `common` theme that holds only
  `resources`.
- Each theme that a `META-INF/keycloak-themes.json` file in the target lists.

A theme from another jar needs the setting `keycloak_themes`:

```toml
keycloak_themes = ["vendor.v2"]
```

A name is letters, digits, dots, hyphens, or underscores.

## What it does not find

- A message key that a template uses and no bundle defines. The FreeMarker
  check, still to come, will find it.
- A key that differs only in case from another key.
- A value that the application parses, such as a number or a URL.

## Comments

A properties file has no comment at the end of a line, because `#` there is
part of the value. Put a [ForePass comment](configuration.md#the-forepass-comment)
on the line above:

```properties
title=Sign in
# forepass:ignore java-properties.duplicate-key -- the second value wins on purpose
title=Sign in again
```

A missing translation is a note about a whole file, with no line. To accept
it, add it to the [accepted-risk register](accepted-risks.md).

## Run it

```bash
forepass code <FOLDER>
```

The properties check is part of the code track. Accept a finding in the
[accepted-risk register](accepted-risks.md).
