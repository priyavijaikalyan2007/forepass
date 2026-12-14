<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: eacb47ea-715d-44a0-8da6-d679cf609ee9
Created: 2026
-->

<!-- AGENT: User documentation for the ForePass configuration hierarchy. -->

# Configuration

ForePass reads configuration from three layers. A later layer overrides an
earlier one.

1. A global file at the tool location. It sets defaults for a machine or a
   continuous integration runner.
2. A per-target file. It states the facts of one target.
3. Optional per-folder files. They override settings for a path inside a target.

Each file is TOML. ForePass never guesses a value that a file can state.

## The tightens-only rule

The layers follow one safety rule. A global or per-folder file may only make a
setting stricter. It may not grant a permission.

- Only the per-target file may grant a permission. The permissions are the
  profiles, the network settings, the permitted hosted providers, the install
  consent, and the test tenants.
- A global or per-folder file that sets a permission is refused. The error
  names the layer and the setting.
- A per-folder file may narrow only the rule settings, the suppressions, and
  the excluded paths. It may not set any other key.

This rule stops one global file from widening access to every target.

## Settings

| Setting | Kind | Who sets it | How layers combine |
|---|---|---|---|
| `output_folder` | Neutral | Any layer | A later layer replaces the value |
| `baseline_store` | Neutral | Any layer | A later layer replaces the value |
| `paths` | Neutral | Global or per-target | A later layer replaces the value |
| `rule_settings` | Neutral | Any layer | The tables merge by key |
| `suppressions` | Neutral | Any layer | The lists join, so a folder adds but never removes |
| `exclude_paths` | Neutral | Any layer | The lists join |
| `profiles` | Permission | Per-target only | A later layer replaces the value |
| `network` | Permission | Per-target only | A later layer replaces the value |
| `providers` | Permission | Per-target only | A later layer replaces the value |
| `install_consent` | Permission | Per-target only | A later layer replaces the value |
| `test_tenants` | Permission | Per-target only | A later layer replaces the value |
| `budget` | Limit (ceiling) | Any layer | The run uses the lowest value any layer sets |
| `request_rate` | Limit (ceiling) | Any layer | The run uses the lowest value any layer sets |
| `min_tool_age_days` | Limit (floor) | Any layer | The run uses the highest value any layer sets |

A ceiling tightens by going down, so the lowest value wins. A floor tightens by
going up, so the highest value wins. The budget defaults to 2.50 United States
dollars. The minimum tool age defaults to seven days.

## The network permission

The `network` setting is a table that maps a tool identifier to a mode. A tool
with a truthy mode may open the network. Every other tool runs offline, which is
the default. Only the per-target file may set it.

Most runners never need the network, because they read files. The .NET runner is
the exception. It restores the target's packages, which needs the network, so it
is off by default. Grant it like this.

```toml
[network]
dotnet = "restore"
```

With the permission, the .NET runner restores with the network once, then builds
the target offline with the network off. Without it, the .NET runner skips and
the report records why.

## Examples

A per-target file grants a permission and sets the output folder.

```toml
output_folder = ".forepass/history"

[profiles]
production = ["read-only"]
staging = ["read-only", "read-write"]
```

A global file lowers the budget for every target on a machine. It may not grant
a profile.

```toml
budget = 1.0
```

A per-folder file adds an exclusion and a suppression. It narrows the scope for
that folder only.

```toml
exclude_paths = ["generated/"]

[[suppressions]]
rule = "example-noisy-rule"
tool = "example-tool"
paths = ["legacy/"]
```
