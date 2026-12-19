# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: cddc3f1e-9077-4025-81e5-04c06e32094b
# Created: 2026

# COMPONENT: ForePassJavaPropertiesCheck
# PURPOSE: Checks Java properties files, Keycloak message bundles, and Keycloak theme files, for row T19-01.
# RELATES: [[ForePassRunner]] [[ForePassCategories]] [[ForePassTemplateRunner]]
# FLOW: code track -> JavaPropertiesRunner.run -> parse each .properties file in-process -> SARIF
# SECURITY: Reads the target without changing it, in-process, and runs nothing. A properties file can
#           hold a password, so a finding names the key and the line, never a value.

"""The Java properties check.

Java reads a properties file with `java.util.Properties.load`. Keycloak reads
its theme files and message bundles that way, and formats each message with
`java.text.MessageFormat`. This check parses each `.properties` file the way
Java does and reports:

- `java-properties.malformed-unicode-escape`, an error: a `\\u` escape without
  four hex digits. Java rejects the whole file.
- `java-properties.duplicate-key`, a warning: a key defined twice in one file.
  Java keeps the last value, so the first is dead.
- `java-properties.messageformat-quote`, a warning: a single `'` in a message
  bundle. `MessageFormat` reads it as the start of quoted text and drops it,
  so `don't` shows as `dont`. Write `''` for one quote.
- `java-properties.missing-translation`, a note: a locale bundle that lacks
  keys of the default bundle, so its users get no translation of them.
- `java-properties.unknown-theme`, a warning: a Keycloak `theme.properties`
  whose `parent` or `import` names no theme that Keycloak or the target has.

A message bundle is a `messages*.properties` file in the `messages` folder of
a Keycloak theme, or a file that the setting `message_format_files` names.
"""

import json
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import sarif
from forepass.core.configuration import Configuration
from forepass.runners import base, exclusions
from forepass.runners.code_security import templates
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "java-properties"
RULE_PREFIX = "java-properties."
RULE_UNICODE = RULE_PREFIX + "malformed-unicode-escape"
RULE_DUPLICATE = RULE_PREFIX + "duplicate-key"
RULE_QUOTE = RULE_PREFIX + "messageformat-quote"
RULE_TRANSLATION = RULE_PREFIX + "missing-translation"
RULE_THEME = RULE_PREFIX + "unknown-theme"

_INFO_URI = "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/Properties.html"
_MAX_FILE_BYTES = 2 * 1024 * 1024
_HEX = frozenset("0123456789abcdefABCDEF")
_KEY_ENDS = frozenset("=: \t\f")
_WHITESPACE = " \t\f"
# The most keys that one missing-translation message names.
_MAX_NAMED_KEYS = 5

# The theme types of Keycloak. A theme is a folder `<name>/<type>/` that holds a `theme.properties` file.
THEME_TYPES = frozenset({"account", "admin", "common", "email", "login", "welcome"})

# The themes that Keycloak 26.8.3 ships, by type, read from its source tree: `themes/src/main/resources/theme`
# and the `maven-resources/theme` folders of the account and admin consoles.
KEYCLOAK_THEMES: Mapping[str, frozenset[str]] = {
    "account": frozenset({"base", "keycloak.v3"}),
    "admin": frozenset({"base", "keycloak.v2"}),
    "common": frozenset({"keycloak"}),
    "email": frozenset({"base", "keycloak"}),
    "login": frozenset({"base", "keycloak", "keycloak.v2"}),
    "welcome": frozenset({"keycloak"}),
}

# Java ends a line only at \n, \r, or \r\n. Python's splitlines also splits at a form feed.
_LINE_BREAK = re.compile(r"\r\n|\r|\n")

# A bundle name with a locale suffix, such as `messages_pt_BR`.
_LOCALE_NAME = re.compile(r"^(?P<base>[A-Za-z0-9.-]+?)_(?P<locale>[a-z]{2,3}(?:_[A-Za-z0-9]+)*)$")


@dataclass(frozen=True)
class Entry:
    """One key and value, as Java reads them.

    Attributes:
        key: The key, with escapes resolved.
        value: The value, with escapes resolved. It is never put in a finding.
        line: The one-based line where the entry starts.
    """

    key: str
    value: str
    line: int


@dataclass
class Parsed:
    """The result of parsing one properties file.

    Attributes:
        entries: Each entry, in file order, duplicates included.
        bad_escapes: The one-based line of each malformed `\\u` escape.
    """

    entries: list[Entry] = field(default_factory=list)
    bad_escapes: list[int] = field(default_factory=list)


def parse(text: str) -> Parsed:
    """Parses properties text the way `java.util.Properties.load` does.

    A natural line that ends in an odd number of backslashes continues on the
    next line, whose leading white space is dropped. A comment line starts
    with `#` or `!` and never continues. The key ends at the first `=`, `:`,
    or white space that no backslash escapes.

    Args:
        text: The file text.

    Returns:
        The entries and the lines of malformed escapes.
    """
    result = Parsed()
    lines = _LINE_BREAK.split(text)
    index = 0
    while index < len(lines):
        start = index
        line = lines[index].lstrip(_WHITESPACE)
        index += 1
        if not line or line[0] in "#!":
            continue
        logical = line
        while _continues(logical) and index < len(lines):
            logical = logical[:-1] + lines[index].lstrip(_WHITESPACE)
            index += 1
        if _continues(logical):
            logical = logical[:-1]
        key_raw, value_raw = _split(logical)
        key, key_bad = _unescape(key_raw)
        value, value_bad = _unescape(value_raw)
        if key_bad or value_bad:
            result.bad_escapes.append(start + 1)
        result.entries.append(Entry(key, value, start + 1))
    return result


def single_quote_at(value: str) -> bool:
    """Returns whether a message holds a `'` that `MessageFormat` drops.

    `''` is one quote. A `'` that opens quoted text around `{` or `}` is
    deliberate, as in `'{0}'`, so it is not reported.
    """
    index = 0
    while index < len(value):
        if value[index] != "'":
            index += 1
            continue
        if value.startswith("''", index):
            index += 2
            continue
        close = value.find("'", index + 1)
        if close == -1:
            return True
        quoted = value[index + 1 : close]
        if "{" not in quoted and "}" not in quoted:
            return True
        index = close + 1
    return False


def properties_files(root: Path, scope: ScanScope) -> list[str]:
    """Finds the `.properties` files in the scan scope, as sorted target-relative paths."""
    return [relative for relative in _walk_files(root, scope) if relative.lower().endswith(".properties")]


def theme_of(relative: str) -> tuple[str, str] | None:
    """Returns the (name, type) of the Keycloak theme whose `theme.properties` is at the path, or None."""
    parts = relative.split("/")
    if len(parts) >= 3 and parts[-1] == "theme.properties" and parts[-2] in THEME_TYPES:
        return parts[-3], parts[-2]
    return None


@dataclass(frozen=True)
class ThemeFolder:
    """A Keycloak theme in the target.

    Attributes:
        name: The theme name, such as "acme".
        theme_type: The theme type, such as "login".
        path: The target-relative folder of the theme and type, such as "themes/acme/login".
    """

    name: str
    theme_type: str
    path: str


def find_theme_folders(root: Path, scope: ScanScope, relatives: Iterable[str]) -> list[ThemeFolder]:
    """Finds the themes of the target that Keycloak would find, with or without a `theme.properties` file.

    Keycloak finds a theme in a themes folder as any folder `<name>/<type>/`,
    and in a jar from its `META-INF/keycloak-themes.json` file. A folder that
    holds a theme with a `theme.properties` file is a themes folder, so each
    of its other `<name>/<type>/` folders is a theme too.

    Args:
        root: The resolved target root.
        scope: The scan scope.
        relatives: The target-relative paths of the properties files.

    Returns:
        The theme folders, in path order.
    """
    found: dict[str, ThemeFolder] = {}
    theme_roots = {
        relative.rsplit("/", 3)[0] if relative.count("/") >= 3 else ""
        for relative in relatives
        if theme_of(relative) is not None
    }
    for theme_root in sorted(theme_roots):
        for name_dir in _subfolders(root, scope, theme_root):
            for type_dir in _subfolders(root, scope, name_dir):
                theme_type = type_dir.rpartition("/")[2]
                if theme_type in THEME_TYPES:
                    found[type_dir] = ThemeFolder(name_dir.rpartition("/")[2], theme_type, type_dir)
    for descriptor in _descriptors(root, scope):
        base_dir = descriptor.rsplit("/", 2)[0] if descriptor.count("/") >= 2 else ""
        for name, theme_type in _descriptor_themes(root / descriptor):
            path = "/".join(part for part in (base_dir, "theme", name, theme_type) if part)
            found.setdefault(path, ThemeFolder(name, theme_type, path))
    return [found[path] for path in sorted(found)]


def is_theme_bundle(relative: str, theme_dirs: frozenset[str]) -> bool:
    """Returns whether a file is a message bundle in the `messages` folder of a Keycloak theme."""
    parts = relative.split("/")
    return (
        len(parts) >= 3
        and parts[-2] == "messages"
        and parts[-1].startswith("messages")
        and "/".join(parts[:-2]) in theme_dirs
    )


def check(
    files: Mapping[str, Parsed],
    bundle_globs: Sequence[str] = (),
    extra_themes: Iterable[str] = (),
    theme_folders: Iterable[ThemeFolder] = (),
) -> list[sarif.Finding]:
    """Checks parsed properties files and returns the findings.

    Args:
        files: Each parsed file, by target-relative path.
        bundle_globs: The globs of the setting `message_format_files`.
        extra_themes: The theme names of the setting `keycloak_themes`.
        theme_folders: The theme folders of the target that hold no `theme.properties`
            file, from `find_theme_folders`.

    Returns:
        The findings, in path and line order.
    """
    themes = {relative: theme for relative in files if (theme := theme_of(relative)) is not None}
    folders = [
        ThemeFolder(name, theme_type, relative.rpartition("/")[0]) for relative, (name, theme_type) in themes.items()
    ]
    folders.extend(theme_folders)
    theme_dirs = frozenset(folder.path for folder in folders)
    patterns = [templates.glob_pattern(glob) for glob in bundle_globs]
    bundles = sorted(
        relative
        for relative in files
        if is_theme_bundle(relative, theme_dirs) or any(pattern.match(relative) for pattern in patterns)
    )
    findings: list[sarif.Finding] = []
    for relative, parsed in sorted(files.items()):
        findings.extend(_escape_findings(relative, parsed))
        findings.extend(_duplicate_findings(relative, parsed))
    for relative in bundles:
        findings.extend(_quote_findings(relative, files[relative]))
    findings.extend(_translation_findings(bundles, files))
    known = _known_themes(((folder.name, folder.theme_type) for folder in folders), extra_themes)
    for relative, (_, theme_type) in sorted(themes.items()):
        findings.extend(_theme_findings(relative, theme_type, files[relative], known))
    return sorted(findings, key=lambda finding: (finding.uri, finding.start_line or 0, finding.rule_id))


class JavaPropertiesRunner:
    """Checks the target's Java properties files in-process."""

    def __init__(self, config: Configuration) -> None:
        self._config = config

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Parses each properties file of the target and returns the findings."""
        root = context.target_path.resolve()
        relatives = properties_files(root, context.scope)
        if not relatives:
            return base.RunnerResult(
                tool_id=TOOL_ID,
                status=base.RunnerStatus.SKIPPED,
                sarif=None,
                message="The target has no Java properties file, so the properties check did not run.",
            )
        files: dict[str, Parsed] = {}
        skipped = 0
        for relative in relatives:
            text = _read(root / relative)
            if text is None:
                skipped += 1
                continue
            files[relative] = parse(text)
        findings = check(
            files,
            self._config.message_format_files(),
            self._config.keycloak_themes(),
            find_theme_folders(root, context.scope, relatives),
        )
        message = f"The properties check read {len(files)} file(s) and reported {len(findings)} finding(s)."
        if skipped:
            message += f" It skipped {skipped} file(s) over 2 MB or not text."
        log = sarif.build_log(TOOL_ID, findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message)


def _walk_files(root: Path, scope: ScanScope) -> list[str]:
    """Returns each regular file in the scan scope, as sorted target-relative paths, without the default exclusions."""
    found = []
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in exclusions.DEFAULT_EXCLUDE_DIRS and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            relative = (relative_dir / name).as_posix()
            path = Path(directory) / name
            if not scope.excludes(relative) and path.is_file() and not path.is_symlink():
                found.append(relative)
    return sorted(found)


def _subfolders(root: Path, scope: ScanScope, relative_dir: str) -> list[str]:
    """Returns the target-relative subfolders of a folder in the scan scope, without links or default exclusions."""
    folder = root / relative_dir if relative_dir else root
    try:
        names = sorted(entry.name for entry in folder.iterdir() if entry.is_dir() and not entry.is_symlink())
    except OSError:
        return []
    result = []
    for name in names:
        relative = f"{relative_dir}/{name}" if relative_dir else name
        if name not in exclusions.DEFAULT_EXCLUDE_DIRS and not scope.excludes(relative):
            result.append(relative)
    return result


def _descriptors(root: Path, scope: ScanScope) -> list[str]:
    """Returns the target-relative paths of each `META-INF/keycloak-themes.json` file in the scan scope."""
    return [
        relative
        for relative in _walk_files(root, scope)
        if relative.endswith("META-INF/keycloak-themes.json")
        and relative.rsplit("/", 2)[-2:] == ["META-INF", "keycloak-themes.json"]
    ]


def _descriptor_themes(path: Path) -> list[tuple[str, str]]:
    """Returns the (name, type) pairs of a `keycloak-themes.json` file, or none when it does not parse.

    The file holds `{"themes": [{"name": "acme", "types": ["login"]}]}`.
    """
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    themes = data.get("themes") if isinstance(data, dict) else None
    pairs = []
    for item in themes if isinstance(themes, list) else []:
        name = item.get("name") if isinstance(item, dict) else None
        types = item.get("types") if isinstance(item, dict) else None
        if not isinstance(name, str) or not name or "/" in name or not isinstance(types, list):
            continue
        pairs.extend((name, kind.lower()) for kind in types if isinstance(kind, str) and kind.lower() in THEME_TYPES)
    return pairs


def _continues(line: str) -> bool:
    """Returns whether a line ends in an odd number of backslashes."""
    count = len(line) - len(line.rstrip("\\"))
    return count % 2 == 1


def _split(logical: str) -> tuple[str, str]:
    """Splits a logical line into its raw key and raw value, as Java does."""
    index = 0
    while index < len(logical):
        char = logical[index]
        if char == "\\":
            index += 2
            continue
        if char in _KEY_ENDS:
            break
        index += 1
    key = logical[:index]
    rest = logical[index:].lstrip(_WHITESPACE)
    if rest[:1] in ("=", ":"):
        rest = rest[1:].lstrip(_WHITESPACE)
    return key, rest


def _unescape(raw: str) -> tuple[str, bool]:
    """Resolves the escapes of a key or a value. Returns the text and whether a `\\u` escape was malformed."""
    out: list[str] = []
    bad = False
    index = 0
    while index < len(raw):
        char = raw[index]
        if char != "\\" or index + 1 >= len(raw):
            out.append(char)
            index += 1
            continue
        code = raw[index + 1]
        if code == "u":
            digits = raw[index + 2 : index + 6]
            if len(digits) == 4 and all(digit in _HEX for digit in digits):
                out.append(chr(int(digits, 16)))
                index += 6
                continue
            bad = True
            index += 2
            continue
        out.append({"t": "\t", "n": "\n", "r": "\r", "f": "\f"}.get(code, code))
        index += 2
    return "".join(out), bad


def _escape_findings(relative: str, parsed: Parsed) -> list[sarif.Finding]:
    """Returns a finding for each line with a malformed `\\u` escape."""
    return [
        sarif.Finding(
            rule_id=RULE_UNICODE,
            message=(
                "A \\u escape without four hex digits. Java rejects the whole file with"
                " \"Malformed \\uxxxx encoding\", so none of its keys load. Write \\\\u for a backslash and a u."
            ),
            uri=relative,
            start_line=line,
            level="error",
        )
        for line in parsed.bad_escapes
    ]


def _duplicate_findings(relative: str, parsed: Parsed) -> list[sarif.Finding]:
    """Returns a finding for each key that an earlier line of the same file already defines."""
    first: dict[str, int] = {}
    findings = []
    for entry in parsed.entries:
        if entry.key in first:
            findings.append(
                sarif.Finding(
                    rule_id=RULE_DUPLICATE,
                    message=(
                        f"The key '{_shown(entry.key)}' is defined again here, after line {first[entry.key]}."
                        " Java keeps the last value, so the earlier one never applies. Keep one of them."
                    ),
                    uri=relative,
                    start_line=entry.line,
                    fingerprint_key=f"{RULE_DUPLICATE}:{entry.key}",
                )
            )
        else:
            first[entry.key] = entry.line
    return findings


def _quote_findings(relative: str, parsed: Parsed) -> list[sarif.Finding]:
    """Returns a finding for each message that holds a `'` that `MessageFormat` drops."""
    return [
        sarif.Finding(
            rule_id=RULE_QUOTE,
            message=(
                f"The message '{_shown(entry.key)}' holds a single ' . MessageFormat reads it as the start of"
                " quoted text and drops it, so \"don't\" shows as \"dont\". Write '' for one quote."
            ),
            uri=relative,
            start_line=entry.line,
            fingerprint_key=f"{RULE_QUOTE}:{entry.key}",
        )
        for entry in parsed.entries
        if single_quote_at(entry.value)
    ]


def _translation_findings(bundles: Sequence[str], files: Mapping[str, Parsed]) -> list[sarif.Finding]:
    """Returns a note for each locale bundle that lacks keys of its default bundle."""
    groups: dict[tuple[str, str], dict[str, str]] = {}
    for relative in bundles:
        folder, _, name = relative.rpartition("/")
        stem = name[: -len(".properties")]
        match = _LOCALE_NAME.match(stem)
        base_name, locale = (match["base"], match["locale"]) if match else (stem, "")
        groups.setdefault((folder, base_name), {})[locale] = relative
    findings = []
    for by_locale in groups.values():
        default = by_locale.get("") or by_locale.get("en")
        if default is None:
            continue
        expected = {entry.key for entry in files[default].entries}
        default_name = default.rpartition("/")[2]
        for locale, relative in sorted(by_locale.items()):
            if relative == default:
                continue
            missing = sorted(expected - {entry.key for entry in files[relative].entries})
            if not missing:
                continue
            named = ", ".join(f"'{_shown(key)}'" for key in missing[:_MAX_NAMED_KEYS])
            more = f", and {len(missing) - _MAX_NAMED_KEYS} more" if len(missing) > _MAX_NAMED_KEYS else ""
            findings.append(
                sarif.Finding(
                    rule_id=RULE_TRANSLATION,
                    message=(
                        f"This bundle lacks {len(missing)} key(s) of {default_name}: {named}{more}."
                        " A user of this locale gets no translation of them."
                    ),
                    uri=relative,
                    level="note",
                    fingerprint_key=f"{RULE_TRANSLATION}:{locale}",
                )
            )
    return findings


def _known_themes(target_themes: Iterable[tuple[str, str]], extra: Iterable[str]) -> dict[str, set[str]]:
    """Returns each theme name that a reference may name, by type."""
    extra_names = set(extra)
    known = {theme_type: set(names) | extra_names for theme_type, names in KEYCLOAK_THEMES.items()}
    for name, theme_type in target_themes:
        known.setdefault(theme_type, set(extra_names)).add(name)
    return known


def _theme_findings(
    relative: str, theme_type: str, parsed: Parsed, known: Mapping[str, set[str]]
) -> list[sarif.Finding]:
    """Returns a finding for a `parent` or `import` that Keycloak cannot resolve.

    Java keeps the last value of a key, so only the last `parent` and the last
    `import` count.
    """
    last = {entry.key: entry for entry in parsed.entries if entry.key in ("parent", "import")}
    findings = []
    for key, entry in sorted(last.items()):
        problem = _parent_problem(entry.value, theme_type, known) if key == "parent" else _import_problem(
            entry.value, known
        )
        if problem is None:
            continue
        findings.append(
            sarif.Finding(
                rule_id=RULE_THEME,
                message=f"The {key} '{_shown(entry.value)}' {problem}",
                uri=relative,
                start_line=entry.line,
                fingerprint_key=f"{RULE_THEME}:{key}:{entry.value}",
            )
        )
    return findings


_FALLBACK = " Keycloak then cannot load this theme. It logs a warning and uses its default theme in its place."
_SETTING_HINT = " When the theme comes from another jar, add its name to the setting keycloak_themes."


def _parent_problem(value: str, theme_type: str, known: Mapping[str, set[str]]) -> str | None:
    """Returns why Keycloak cannot find a parent theme, or None when it can.

    Keycloak looks the parent up by the exact value, among themes of the same type.
    """
    names = known.get(theme_type, set())
    if value in names:
        return None
    if not value:
        return "is empty, so Keycloak looks for a theme with no name." + _FALLBACK
    if value != value.rstrip() and value.rstrip() in names:
        return "ends in white space, which Keycloak keeps as part of the name." + _FALLBACK
    return f"names no {theme_type} theme of Keycloak 26.8.3 or of the target." + _FALLBACK + _SETTING_HINT


def _import_problem(value: str, known: Mapping[str, set[str]]) -> str | None:
    """Returns why Keycloak cannot resolve an import, or None when it can.

    Keycloak splits the value at each `/`, with Java's `String.split`, which
    drops empty strings at the end. It takes the first part as the type and the
    second as the name, so the value holds one theme, such as `common/keycloak`.
    """
    parts = value.split("/")
    while parts and not parts[-1]:
        parts.pop()
    hint = " The import takes one theme, not a list." if "," in value else ""
    if len(parts) < 2:
        return (
            "is not a type and a name, such as common/keycloak, so Keycloak fails with an error when it"
            " loads this theme." + hint
        )
    theme_type, name = parts[0], parts[1]
    if theme_type.lower() not in THEME_TYPES or theme_type != theme_type.strip():
        return (
            f"starts with '{_shown(theme_type)}', which is not a theme type, so Keycloak fails with an error"
            " when it loads this theme. The types are " + ", ".join(sorted(THEME_TYPES)) + "." + hint
        )
    if name in known.get(theme_type.lower(), set()):
        return None
    return (
        f"names no {theme_type.lower()} theme '{_shown(name)}' of Keycloak 26.8.3 or of the target."
        + hint
        + _FALLBACK
        + _SETTING_HINT
    )


def _shown(text: str) -> str:
    """Returns a key or a theme name, cut short and with line breaks removed, for a message."""
    flat = text.replace("\r", " ").replace("\n", " ")
    return flat if len(flat) <= 80 else flat[:77] + "..."


def _read(path: Path) -> str | None:
    """Reads a properties file as text, or returns None when it is too large or binary.

    Java 9 and later read a resource bundle as UTF-8, so the check does too.
    """
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")
