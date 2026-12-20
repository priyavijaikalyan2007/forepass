#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 8ee650d5-f525-461b-a85a-a8bc3ffc5672
# Created: 2026

# COMPONENT: ForePassKeycloakThemeMessagesRefresh
# PURPOSE: Rewrites the pinned message keys of Keycloak's built-in themes from a Keycloak source tree.
# RELATES: [[ForePassKeycloakThemeMessages]], [[ForePassFreeMarkerTemplateCheck]]
# FLOW: Keycloak source tree -> theme.properties + messages_en.properties -> keycloak_theme_messages.py
# SECURITY: A maintainer runs it on a Keycloak source tree. It reads files and writes one data module.

"""Refreshes the pinned message keys of Keycloak's built-in themes.

It reads each built-in theme of a Keycloak source tree: its `theme.properties`,
for the parent and the import, and its `messages/messages_en.properties`, for
the keys. The themes live in `themes/src/main/resources/theme` and in the
`maven-resources/theme` folders of the account and admin consoles.

The admin console's `keycloak.v2` theme holds over 4,000 keys for its React
code. It is pinned without keys, so a target theme that extends it is not
checked for message keys.

Run it from the repository root, with the path of an unpacked Keycloak source
tree of the release to pin:

    python3 scripts/refresh_keycloak_theme_messages.py ~/src/keycloak-26.8.3 26.8.3
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src" / "tool"))

from forepass.runners.code_security import java_properties  # noqa: E402

_OUTPUT = Path("src/tool/forepass/runners/code_security/keycloak_theme_messages.py")
_THEME_ROOTS = (
    "themes/src/main/resources/theme",
    "js/apps/account-ui/maven-resources/theme",
    "js/apps/admin-ui/maven-resources/theme",
)
# Themes pinned without keys, because their keys serve React code and not templates.
_WITHOUT_KEYS = frozenset({("admin", "keycloak.v2")})

_HEADER = '''# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5ba40dec-a84a-4390-bc61-b9ab2b19034d
# Created: 2026

# COMPONENT: ForePassKeycloakThemeMessages
# PURPOSE: Pins the parent, the import, and the English message keys of each built-in Keycloak theme.
# RELATES: [[ForePassFreeMarkerTemplateCheck]], [[ForePassKeycloakThemeMessagesRefresh]]
# FLOW: scripts/refresh_keycloak_theme_messages.py -> this module -> freemarker_template
# SECURITY: Data only. scripts/refresh_keycloak_theme_messages.py writes this file. Do not edit it by hand.

"""The built-in themes of Keycloak `KEYCLOAK_VERSION`.

`THEMES` maps (type, name) to the theme's parent, its import, and the keys of
its `messages/messages_en.properties`. The keys are None for a theme pinned
without keys.
"""

'''


def _read(path: Path) -> java_properties.Parsed | None:
    """Parses a properties file, or returns None when it does not exist."""
    if not path.is_file():
        return None
    return java_properties.parse(path.read_text(encoding="utf-8"))


def main() -> int:
    """Writes the data module."""
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    tree, version = Path(sys.argv[1]), sys.argv[2]
    themes: dict[tuple[str, str], tuple[str, str, list[str] | None]] = {}
    for theme_root in _THEME_ROOTS:
        for name_dir in sorted((tree / theme_root).iterdir()):
            for type_dir in sorted(name_dir.iterdir()) if name_dir.is_dir() else []:
                key = (type_dir.name, name_dir.name)
                if type_dir.name not in java_properties.THEME_TYPES:
                    continue
                descriptor = _read(type_dir / "theme.properties")
                values = {entry.key: entry.value for entry in descriptor.entries} if descriptor else {}
                bundle = _read(type_dir / "messages" / "messages_en.properties")
                found = {entry.key for entry in bundle.entries} if bundle else set()
                keys = None if key in _WITHOUT_KEYS else sorted(found)
                themes[key] = (values.get("parent", ""), values.get("import", ""), keys)
    lines = [_HEADER, f'KEYCLOAK_VERSION = "{version}"', ""]
    lines.append("THEMES: dict[tuple[str, str], tuple[str, str, frozenset[str] | None]] = {")
    for (theme_type, name), (parent, imported, keys) in sorted(themes.items()):
        if keys is None:
            lines.append(f'    ("{theme_type}", "{name}"): ("{parent}", "{imported}", None),')
            continue
        lines.append(f'    ("{theme_type}", "{name}"): ("{parent}", "{imported}", frozenset({{')
        lines.extend(f"        {key!r}," for key in keys)
        lines.append("    })),")
    lines.append("}")
    _OUTPUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {len(themes)} themes of Keycloak {version} to {_OUTPUT}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
