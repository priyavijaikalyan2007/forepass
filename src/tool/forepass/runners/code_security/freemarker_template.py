# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ecd05b15-5bd6-49c8-8469-50dc86e04ec6
# Created: 2026

# COMPONENT: ForePassFreeMarkerTemplateCheck
# PURPOSE: Reports escaping that a FreeMarker template turns off, dangerous built-ins, dead msg defaults, and
#   Keycloak message keys that no bundle defines.
# RELATES: [[ForePassJavaPropertiesCheck]], [[ForePassKeycloakThemeMessages]]
# FLOW: .ftl files + theme bundles -> pattern scan -> findings
# SECURITY: Reads the target's templates as text. It runs no template and no Java.

"""The FreeMarker template check.

It reads each `.ftl`, `.ftlh`, and `.ftlx` file as text, without FreeMarker,
and reports:

- `freemarker-template.unsanitized-no-esc`, a warning: `?no_esc` on a value
  that does not come straight from a sanitizer, such as Keycloak's
  `kcSanitize`. The value then reaches the page without HTML escaping.
- `freemarker-template.escaping-off`, a warning: `<#noautoesc>`, or an
  `<#ftl>` header with `auto_esc=false`. In a template whose output is HTML,
  also an `<#ftl>` header with the `plainText` or `undefined` output format,
  and an `<#outputformat>` block of those formats that writes a value. A
  block that only captures text with `<#assign>` writes nothing, because the
  text is escaped where the page writes it. The `JavaScript`, `JSON`, and
  `CSS` formats switch the context on purpose, such as in a `<script>` block,
  where Keycloak writes its strings with `?c`.
- `freemarker-template.dangerous-builtin`, a warning: `?interpret`, `?eval`,
  `?new`, or `?api`, which run text as a template or reach Java objects.
- `freemarker-template.msg-default-never-used`, a warning: `msg(...)!` or
  `msg(...)??`. Keycloak's `msg` returns the key itself when the key is
  missing, so the default never shows and the test is always true.
- `freemarker-template.unknown-message-key`, a warning: `msg("key")` with a key
  that no bundle of the theme, its parents and import, the target's
  `theme-resources`, a realm's localization texts, or Keycloak's built-in
  themes defines. Keycloak then shows the key itself.

In a template that writes HTML, `html_a11y` adds `freemarker-template.image-alt`
and `freemarker-template.form-label`, for rows T18-04 and T18-06.

The FreeMarker parse, in `freemarker_parse`, parses each template with
FreeMarker itself, in a container.
"""

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import sarif
from forepass.core.configuration import Configuration
from forepass.runners import base, scan_scope
from forepass.runners.code_security import html_a11y, java_properties, keycloak_theme_messages, keycloak_version
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "freemarker-template"
RULE_PREFIX = "freemarker-template."
RULE_NO_ESC = RULE_PREFIX + "unsanitized-no-esc"
RULE_ESCAPE_OFF = RULE_PREFIX + "escaping-off"
RULE_BUILTIN = RULE_PREFIX + "dangerous-builtin"
RULE_DEAD_DEFAULT = RULE_PREFIX + "msg-default-never-used"
RULE_UNKNOWN_KEY = RULE_PREFIX + "unknown-message-key"

_INFO_URI = "https://freemarker.apache.org/docs/dgui_misc_autoescaping.html"
_SUFFIXES = (".ftl", ".ftlh", ".ftlx")
SUFFIXES = _SUFFIXES
_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_SANITIZERS = frozenset({"kcSanitize"})
# The output formats of FreeMarker that write text without escaping, where markup is expected. JavaScript,
# JSON, and CSS do not escape either, but a template switches to them on purpose for a script or a style.
_NOT_ESCAPING = frozenset({"plainText", "undefined"})
_CAPTURE = re.compile(r"[<\[]#assign\s+[\w.]+\s*[>\]].*?[<\[]/#assign\s*[>\]]", re.DOTALL)
_BLOCK_END = re.compile(r"[<\[]/#(?:outputformat|outputFormat)\s*[>\]]")
# The Keycloak theme types whose pages are HTML.
_HTML_THEME_TYPES = frozenset({"login", "account", "admin", "welcome", "common"})

_COMMENT = re.compile(r"<#--.*?-->|\[#--.*?--\]", re.DOTALL)
_NO_ESC = re.compile(r"\?\s*(?:no_esc|noEsc)\b")
_NOAUTOESC = re.compile(r"[<\[]#(?:noautoesc|noAutoEsc)\b")
_OUTPUTFORMAT = re.compile(r"[<\[]#(?:outputformat|outputFormat)\s+(?:\"([^\"]*)\"|'([^']*)')")
_FTL_HEADER = re.compile(r"[<\[]#ftl\b([^>\]]*)[>\]]")
_AUTO_ESC_OFF = re.compile(r"\b(?:auto_esc|autoEsc)\s*=\s*false\b")
_HEADER_FORMAT = re.compile(r"\b(?:output_format|outputFormat)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
_BUILTIN = re.compile(r"\?\s*(interpret|eval|new|api)\b")
_MSG_CALL = re.compile(r"(?<![\w.])(msg|advancedMsg)\s*\(")
_KEY_LITERAL = re.compile(r"\s*(?:\"([^\"\\$]*)\"|'([^'\\$]*)')\s*[,)]")
_IDENTIFIER_BEFORE = re.compile(r"([A-Za-z_][\w.]*)\s*$")
_LOCALIZATION = "localizationTexts"
_MAX_JSON_BYTES = 8 * 1024 * 1024


@dataclass
class Context:
    """What the message key rule knows about the target.

    Attributes:
        themes: The target's themes, by (type, name), with their first folder and the keys of all their folders.
        folders: Each theme folder of the target, with its (type, name). Two folders can hold one theme, such as
            one with a `theme.properties` file and one that a `keycloak-themes.json` file names.
        folder_keys: The keys of each theme folder, with those of the other folders of its theme in its module.
            Two resource folders of one module, such as `resources` and `resources-community`, go into one jar.
        descriptors: The parent and import of each target theme, by (type, name).
        shared: The keys of the target's `theme-resources` bundles and its realms' localization texts.
        extra: The theme names of the setting `keycloak_themes`, whose keys are out of sight.
        versions: The Keycloak versions that the target's poms and base images name.
    """

    themes: dict[tuple[str, str], tuple[str, set[str]]] = field(default_factory=dict)
    folders: dict[str, tuple[str, str]] = field(default_factory=dict)
    folder_keys: dict[str, set[str]] = field(default_factory=dict)
    versions: frozenset[str] = frozenset()
    descriptors: dict[tuple[str, str], tuple[str, str]] = field(default_factory=dict)
    shared: set[str] = field(default_factory=set)
    extra: frozenset[str] = frozenset()


class FreeMarkerTemplateRunner:
    """Checks the target's FreeMarker templates in-process."""

    def __init__(self, config: Configuration | None = None) -> None:
        """Creates the runner.

        Args:
            config: The configuration, for the settings freemarker_sanitizers and keycloak_themes.
        """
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
        """Reads each FreeMarker template of the target and returns the findings."""
        root = context.target_path.resolve()
        files = _walk(root, context.scope)
        templates = [relative for relative in files if relative.lower().endswith(_SUFFIXES)]
        if not templates:
            return base.no_input(base.RunnerResult(
                tool_id=TOOL_ID,
                status=base.RunnerStatus.SKIPPED,
                sarif=None,
                message="The target has no FreeMarker template, so the FreeMarker check did not run.",
            ))
        sanitizers = DEFAULT_SANITIZERS | (self._config.freemarker_sanitizers() if self._config else frozenset())
        extra = self._config.keycloak_themes() if self._config else frozenset()
        known = build_context(root, context.scope, files, extra)
        known.versions = keycloak_version.target_versions(root, context.scope)
        findings: list[sarif.Finding] = []
        unreadable: list[str] = []
        accessibility = self._config.template_accessibility() if self._config else True
        for relative in templates:
            text = _read(root / relative)
            if text is None:
                unreadable.append(relative)
                continue
            findings.extend(check_template(relative, text, sanitizers, known))
            if accessibility and is_html(relative, known) is not False:
                # Rows T18-04 and T18-06: an image without alternative text and a form field without a label.
                findings.extend(html_a11y.check(relative, text, html_a11y.FREEMARKER, RULE_PREFIX))
        message = (
            f"The FreeMarker check read {len(templates) - len(unreadable)} template(s) and reported"
            f" {len(findings)} finding(s)."
        )
        if unreadable:
            message += f" It could not read {len(unreadable)} template(s), which are over 2 MB or not text."
        if not accessibility:
            message += " Its accessibility checks are off, through the setting template_accessibility."
        pinned = keycloak_theme_messages.KEYCLOAK_VERSION
        if known.versions and pinned not in known.versions:
            message += (
                f" The message keys are those of Keycloak {pinned}, and the target names Keycloak"
                f" {', '.join(sorted(known.versions))}. So a missing key is a note."
            )
        log = sarif.build_log(TOOL_ID, findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=frozenset(unreadable))


def check_template(
    relative: str, text: str, sanitizers: frozenset[str] = DEFAULT_SANITIZERS, known: Context | None = None
) -> list[sarif.Finding]:
    """Returns the findings of one template.

    Args:
        relative: The template's path, relative to the target root.
        text: The template's text.
        sanitizers: The functions whose result may pass to `?no_esc`.
        known: The themes and keys of the target, for the message key rule. None leaves that rule out.
    """
    code = ftl_code(blank_comments(text))
    finder = _Finder(relative, text, code)
    finder.no_esc(sanitizers)
    finder.escaping_off(is_html(relative, known))
    finder.builtins()
    # The msg rules read Keycloak's msg, so they apply to a template of a Keycloak theme or of theme-resources.
    if known is None or is_keycloak_template(relative, known):
        finder.msg_calls(
        _keys_for(relative, known) if known is not None else None,
        sorted(known.versions) if known is not None and known.versions else [],
    )
    return finder.findings


def is_html(relative: str, known: Context | None) -> bool | None:
    """Returns whether a template writes HTML, or None when the check cannot tell.

    FreeMarker treats `.ftlh` as HTML and `.ftlx` as XML. Keycloak sets the HTML output format for each `.ftl`
    file, and its email themes write HTML in `html/` and text in `text/`.
    """
    lowered = relative.lower()
    if lowered.endswith(".ftlh"):
        return True
    if lowered.endswith(".ftlx"):
        return False
    if "theme-resources/templates/" in relative:
        # A provider's email templates follow the email theme's folders: text in `text/`, HTML in `html/`.
        return not relative.split("theme-resources/templates/", 1)[1].startswith("text/")
    for path, (theme_type, _) in (known.folders.items() if known is not None else []):
        if relative.startswith(path + "/"):
            if theme_type in _HTML_THEME_TYPES:
                return True
            if theme_type == "email":
                inside = relative[len(path) + 1:]
                return True if inside.startswith("html/") else False if inside.startswith("text/") else None
    return None


def is_keycloak_template(relative: str, known: Context) -> bool:
    """Returns whether a template belongs to a Keycloak theme of the target or to a provider's theme-resources."""
    return "theme-resources/templates/" in relative or any(
        relative.startswith(path + "/") for path in known.folders
    )


def blank_comments(text: str) -> str:
    """Replaces each FreeMarker comment with spaces, and keeps its line breaks so that lines stay the same."""
    return _COMMENT.sub(lambda match: re.sub(r"[^\n]", " ", match.group(0)), text)


_FTL_STARTS = ("${", "#{", "[=", "<#", "</#", "<@", "</@", "[#", "[/#", "[@", "[/@")
_CLOSERS = {"${": "}", "#{": "}", "[=": "]"}


def ftl_code(text: str) -> str:
    """Keeps the FreeMarker code of a template, its interpolations and tags, and blanks the rest.

    The static HTML and the inline JavaScript of a page can hold `?new` or `msg(`, which are not FreeMarker.
    Line breaks stay, so that lines stay the same.
    """
    kept = [char if char == "\n" else " " for char in text]
    index = 0
    while index < len(text):
        start = next((marker for marker in _FTL_STARTS if text.startswith(marker, index)), None)
        if start is None:
            index += 1
            continue
        end = _region_end(text, index + len(start), _CLOSERS.get(start, "]" if start[0] == "[" else ">"))
        kept[index:end + 1] = text[index:end + 1]
        index = end + 1
    return "".join(kept)


def _region_end(text: str, index: int, closer: str) -> int:
    """Returns the index of the closer of an interpolation or a tag, outside strings and brackets."""
    depth = 0
    while index < len(text):
        char = text[index]
        if char in "\"'":
            index = _string_end(text, index)
        elif char in "({[":
            depth += 1
        elif char in ")}]" and depth > 0:
            depth -= 1
        elif char == closer and depth == 0:
            return index
        index += 1
    return len(text) - 1


class _Finder:
    """Collects the findings of one template."""

    def __init__(self, relative: str, text: str, code: str) -> None:
        self.relative = relative
        self.text = text
        self.code = code
        self.findings: list[sarif.Finding] = []
        self._seen: dict[str, int] = {}

    def add(self, rule: str, offset: int, message: str, key: str, level: str = "warning") -> None:
        """Adds a finding at an offset of the template, with a fingerprint that survives a move."""
        occurrence = self._seen.get(f"{rule}:{key}", 0)
        self._seen[f"{rule}:{key}"] = occurrence + 1
        self.findings.append(
            sarif.Finding(
                rule_id=rule,
                message=message,
                uri=self.relative,
                start_line=self.code.count("\n", 0, offset) + 1,
                level=level,
                fingerprint_key=f"{rule}:{key}:{occurrence}",
            )
        )

    def no_esc(self, sanitizers: frozenset[str]) -> None:
        """Reports `?no_esc` on a value that does not come straight from a sanitizer."""
        for match in _NO_ESC.finditer(self.code):
            if _is_sanitized(self.code, match.start(), sanitizers):
                continue
            operand = _operand_before(self.code, match.start())
            names = ", ".join(f"`{name}`" for name in sorted(sanitizers))
            self.add(
                RULE_NO_ESC,
                match.start(),
                f"`{operand}?no_esc` writes the value without HTML escaping, and the value does not come straight"
                f" from a sanitizer ({names}). A value that holds user input then becomes markup on the page,"
                " which is cross-site scripting. Pass the value through a sanitizer, or drop `?no_esc`.",
                operand,
            )

    def escaping_off(self, html: bool | None) -> None:
        """Reports a directive or a header that turns escaping off where the output needs it."""
        for match in _NOAUTOESC.finditer(self.code):
            self.add(
                RULE_ESCAPE_OFF,
                match.start(),
                "`<#noautoesc>` turns HTML escaping off for its whole block. A value in it that holds user input"
                " becomes markup on the page. Escape each value, and use `?no_esc` only on sanitized values.",
                "noautoesc",
            )
        for match in _FTL_HEADER.finditer(self.code):
            header = match.group(1)
            if _AUTO_ESC_OFF.search(header):
                self.add(
                    RULE_ESCAPE_OFF,
                    match.start(),
                    "The `<#ftl>` header sets `auto_esc=false`, so the template escapes no value. A value that"
                    " holds user input becomes markup on the page.",
                    "auto_esc",
                )
            found = _HEADER_FORMAT.search(header)
            name = (found.group(1) if found.group(1) is not None else found.group(2)) if found else None
            if html and name in _NOT_ESCAPING:
                self.add(
                    RULE_ESCAPE_OFF,
                    match.start(),
                    f'The `<#ftl>` header sets the output format "{name}" in a template that writes HTML. So the'
                    " template escapes no value, and a value that holds user input becomes markup on the page.",
                    f"output_format:{name}",
                )
        if not html:
            return
        for match in _OUTPUTFORMAT.finditer(self.code):
            name = match.group(1) if match.group(1) is not None else match.group(2)
            if name not in _NOT_ESCAPING:
                continue
            end = _BLOCK_END.search(self.code, match.end())
            block = self.code[match.end():end.start() if end else len(self.code)]
            if "${" not in _CAPTURE.sub("", block):
                # The block only captures text, which the page escapes where it writes it.
                continue
            self.add(
                RULE_ESCAPE_OFF,
                match.start(),
                f'`<#outputformat "{name}">` writes the values of its block without escaping, in a template that'
                " writes HTML. A value that holds user input becomes markup on the page.",
                f"outputformat:{name}",
            )

    def builtins(self) -> None:
        """Reports the built-ins that run text as a template or reach Java objects."""
        for match in _BUILTIN.finditer(self.code):
            builtin = match.group(1)
            self.add(
                RULE_BUILTIN,
                match.start(),
                f"`?{builtin}` {_BUILTIN_RISKS[builtin]} FreeMarker's guide counts it among the built-ins that a"
                " page template should not need.",
                builtin,
            )

    def msg_calls(self, keys: set[str] | None, versions: list[str]) -> None:
        """Reports a dead default on a msg call, and a literal key that no bundle defines.

        When the target names Keycloak versions and none is the pinned one, a missing key is a note, because
        the keys of the built-in themes change between releases.
        """
        pinned = keycloak_theme_messages.KEYCLOAK_VERSION
        other = bool(versions) and pinned not in versions
        for match in _MSG_CALL.finditer(self.code):
            name = match.group(1)
            close = _matching_close(self.code, match.end() - 1)
            if close is None:
                continue
            after = _skip_space(self.code, close + 1)
            before = _skip_space_back(self.code, match.start())
            if after < len(self.code) and self.code[after] == ")" and before >= 0 and self.code[before] == "(":
                # `(msg("a"))!"b"`: the default applies to the parenthesized call.
                after = _skip_space(self.code, after + 1)
            rest = self.code[after:after + 2]
            if rest == "??" or (rest[:1] == "!" and rest != "!="):
                operator = "??" if rest == "??" else "!"
                effect = "the test is always true" if operator == "??" else "the default never shows"
                self.add(
                    RULE_DEAD_DEFAULT,
                    match.start(),
                    f"Keycloak's `{name}` returns the key itself when no bundle defines it, and never a missing"
                    f" value. So `{operator}` after `{name}(...)` does nothing: {effect}. Define the key in the"
                    " theme's messages instead.",
                    name,
                )
            literal = _KEY_LITERAL.match(self.code, match.end())
            if name != "msg" or keys is None or literal is None:
                continue
            key = literal.group(1) if literal.group(1) is not None else literal.group(2)
            if key and key not in keys:
                self.add(
                    RULE_UNKNOWN_KEY,
                    match.start(),
                    f'`msg("{key}")` names a key that no message bundle defines. The bundles are the theme\'s, its'
                    f" parents' and imports', the target's theme-resources, and a realm's localization texts in the"
                    f" target. The built-in themes of Keycloak {keycloak_theme_messages.KEYCLOAK_VERSION} count too."
                    " Keycloak then shows"
                    " the key itself on the page. Define the key in the theme's messages."
                    + (
                        f" The target names Keycloak {', '.join(versions)}, whose built-in keys can differ."
                        if other
                        else ""
                    ),
                    key,
                    level="note" if other else "warning",
                )


_BUILTIN_RISKS = {
    "interpret": "runs a string as a template. When the string holds user input, the user writes template code.",
    "eval": "runs a string as a FreeMarker expression. When the string holds user input, the user writes code.",
    "new": "creates a Java object of a named class, such as `freemarker.template.utility.Execute`, which runs a"
    " shell command. Keycloak's class resolver blocks it, and other applications may not.",
    "api": "reaches the Java methods of the object behind a value, beyond the data that the page needs.",
}


def _is_sanitized(code: str, end: int, sanitizers: frozenset[str]) -> bool:
    """Returns whether the expression that ends at `end` is a call of a sanitizer, with any wrapping parentheses.

    In `(kcSanitize(x))?no_esc` the call fills the parentheses. In `(a + kcSanitize(x))?no_esc` it does not,
    so only part of the value is sanitized.
    """
    close = _skip_space_back(code, end)
    must_start = -1
    while close >= 0 and code[close] == ")":
        start = _matching_open(code, close)
        if start is None:
            return False
        window_start = max(0, start - 200)
        name = _IDENTIFIER_BEFORE.search(code[window_start:start])
        if name is not None:
            begins = window_start + name.start()
            return name.group(1).rsplit(".", 1)[-1] in sanitizers and (must_start < 0 or begins == must_start)
        # Wrapping parentheses: the expression inside must be one sanitizer call.
        must_start = _skip_space(code, start + 1)
        close = _skip_space_back(code, close)
    return False


def _operand_before(code: str, end: int) -> str:
    """Returns a short text of the expression before `?no_esc`, for the message."""
    start = end
    depth = 0
    while start > 0:
        char = code[start - 1]
        if char in ")]":
            depth += 1
        elif char in "([":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and not (char.isalnum() or char in "_.!\"'"):
            break
        start -= 1
    operand = " ".join(code[start:end].split())
    return operand if len(operand) <= 60 else operand[:57] + "..."


def _matching_close(code: str, open_index: int) -> int | None:
    """Returns the index of the `)` that closes the `(` at `open_index`, skipping string literals."""
    depth = 0
    index = open_index
    while index < len(code):
        char = code[index]
        if char in "\"'":
            index = _string_end(code, index)
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _matching_open(code: str, close_index: int) -> int | None:
    """Returns the index of the `(` that opens the `)` at `close_index`, skipping string literals."""
    depth = 0
    index = close_index
    while index >= 0:
        char = code[index]
        if char in "\"'":
            start = code.rfind(char, 0, index)
            index = start if start >= 0 else index
        elif char == ")":
            depth += 1
        elif char == "(":
            depth -= 1
            if depth == 0:
                return index
        index -= 1
    return None


def _string_end(code: str, start: int) -> int:
    """Returns the index of the quote that ends the string literal starting at `start`."""
    quote = code[start]
    index = start + 1
    while index < len(code):
        if code[index] == "\\":
            index += 2
            continue
        if code[index] == quote:
            return index
        index += 1
    return len(code) - 1


def _skip_space(code: str, index: int) -> int:
    """Returns the first index at or after `index` that is not white space."""
    while index < len(code) and code[index].isspace():
        index += 1
    return index


def _skip_space_back(code: str, index: int) -> int:
    """Returns the last index before `index` that is not white space, or -1."""
    index -= 1
    while index >= 0 and code[index].isspace():
        index -= 1
    return index


def build_context(root: Path, scope: ScanScope, files: list[str], extra: frozenset[str]) -> Context:
    """Reads the target's themes, bundles, and realm localization texts, for the message key rule."""
    context = Context(extra=extra)
    properties = [relative for relative in files if relative.lower().endswith(".properties")]
    folders = []
    for relative in properties:
        theme = java_properties.theme_of(relative)
        if theme is not None:
            folders.append(java_properties.ThemeFolder(theme[0], theme[1], relative.rpartition("/")[0]))
    folders.extend(java_properties.find_theme_folders(root, scope, properties))
    for folder in folders:
        key = (folder.theme_type, folder.name)
        if folder.path in context.folders:
            continue
        context.folders[folder.path] = key
        keys: set[str] = set()
        for relative in properties:
            if relative.startswith(folder.path + "/messages/messages"):
                keys.update(_bundle_keys(root / relative))
        context.folder_keys[folder.path] = set(keys)
        for other, other_key in context.folders.items():
            module = _module_root(folder.path)
            if other != folder.path and other_key == key and module is not None and _module_root(other) == module:
                context.folder_keys[other].update(keys)
                context.folder_keys[folder.path].update(context.folder_keys[other])
        if key in context.themes:
            # A theme that a parent names may be in either folder, so its keys join for that lookup.
            context.themes[key][1].update(keys)
        else:
            context.themes[key] = (folder.path, keys)
        descriptor = root / folder.path / "theme.properties"
        values = {}
        if descriptor.is_file():
            parsed = _parse_properties(descriptor)
            values = {entry.key: entry.value for entry in parsed.entries} if parsed else {}
        if any(context.descriptors.get(key, ("", ""))):
            continue
        context.descriptors[key] = (values.get("parent", ""), values.get("import", ""))
    for relative in properties:
        if "theme-resources/messages/messages" in relative:
            context.shared.update(_bundle_keys(root / relative))
    for relative in files:
        if relative.lower().endswith(".json"):
            context.shared.update(_localization_keys(root / relative))
    return context


def _keys_for(relative: str, known: Context) -> set[str] | None:
    """Returns the keys that a template may name, or None when the check cannot tell them."""
    owner = None
    owner_path = ""
    for path, key in known.folders.items():
        if relative.startswith(path + "/") and (owner is None or len(path) > len(owner_path)):
            owner, owner_path = key, path
    if owner is not None:
        return _theme_keys(owner, known, own=known.folder_keys.get(owner_path))
    if "theme-resources/templates/" in relative:
        # A provider's template renders in the active theme of its type: Keycloak's or one of the target's.
        # Its email templates sit in `html/` and `text/`, as in an email theme. The others are login pages.
        inside = relative.split("theme-resources/templates/", 1)[1]
        theme_type = "email" if inside.startswith(("html/", "text/")) else "login"
        keys = set(known.shared)
        for key in [(theme_type, "base"), *[key for key in known.themes if key[0] == theme_type]]:
            theme_keys = _theme_keys(key, known)
            if theme_keys is None:
                return None
            keys.update(theme_keys)
        return keys
    return None


def _theme_keys(
    start: tuple[str, str], known: Context, depth: int = 0, own: set[str] | None = None
) -> set[str] | None:
    """Returns the keys of a theme, its parents, and its imports, or None when one of them is out of sight.

    `own` holds the keys of the template's own theme folder, in place of the keys of every folder of the theme.
    """
    if depth > 20:
        return None
    theme_type, name = start
    if start in known.themes:
        keys = set(known.themes[start][1] if own is None else own) | known.shared
        parent, imported = known.descriptors.get(start, ("", ""))
    elif start in keycloak_theme_messages.THEMES:
        parent, imported, pinned = keycloak_theme_messages.THEMES[start]
        if pinned is None:
            return None
        keys = set(pinned) | known.shared
    else:
        return None
    if name in known.extra and start not in known.themes:
        return None
    for reference in _references(theme_type, parent, imported):
        more = _theme_keys(reference, known, depth + 1)
        if more is None:
            return None
        keys.update(more)
    return keys


def _module_root(path: str) -> str | None:
    """Returns the module folder of a path under `src/main/`, or None for a path outside that layout."""
    if path.startswith("src/main/"):
        return ""
    return path.split("/src/main/", 1)[0] if "/src/main/" in path else None


def _references(theme_type: str, parent: str, imported: str) -> Iterator[tuple[str, str]]:
    """Yields the (type, name) of a theme's parent and import."""
    if parent:
        yield theme_type, parent
    parts = [part for part in imported.split("/") if part]
    if len(parts) >= 2:
        yield parts[0].lower(), parts[1]


def _bundle_keys(path: Path) -> set[str]:
    """Returns the keys of a properties file, or none when it cannot be read."""
    parsed = _parse_properties(path)
    return {entry.key for entry in parsed.entries} if parsed else set()


def _parse_properties(path: Path) -> java_properties.Parsed | None:
    """Parses a properties file, or returns None when it is too large or cannot be read."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        return java_properties.parse(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None


def _localization_keys(path: Path) -> set[str]:
    """Returns the keys of each realm's `localizationTexts` in a JSON file, such as a realm export."""
    try:
        if path.stat().st_size > _MAX_JSON_BYTES:
            return set()
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    if _LOCALIZATION not in text:
        return set()
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return set()
    return set(_walk_localization(document, 0))


def _walk_localization(node: object, depth: int) -> Iterable[str]:
    """Yields the message keys under each `localizationTexts` object of a JSON value."""
    if depth > 50:
        return
    if isinstance(node, dict):
        for name, value in node.items():
            if name == _LOCALIZATION and isinstance(value, dict):
                for texts in value.values():
                    if isinstance(texts, dict):
                        yield from (key for key in texts if isinstance(key, str))
            else:
                yield from _walk_localization(value, depth + 1)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_localization(item, depth + 1)


def _walk(root: Path, scope: ScanScope) -> list[str]:
    """Returns each regular file in the scan scope, as a sorted target-relative path."""
    return scan_scope.scoped_files(root, scope)


def _read(path: Path) -> str | None:
    """Reads a template as UTF-8, or returns None when it is too large or binary."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def walk(root: Path, scope: ScanScope) -> list[str]:
    """Returns each file of the target that the scan scope keeps, relative to the root. The FreeMarker parse uses it."""
    return _walk(root, scope)
