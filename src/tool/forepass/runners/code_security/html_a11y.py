# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 25c45b2d-f36b-4ac0-b2b9-9d20d55799c9
# Created: 2026

# COMPONENT: ForePassTemplateAccessibility
# PURPOSE: Finds an image without alternative text and a form field without a label in the HTML of a FreeMarker or
#   Velocity template, for rows T18-04 and T18-06.
# RELATES: [[ForePassFreeMarkerTemplateCheck]], [[ForePassVelocityTemplateCheck]]
# FLOW: template text -> start tags, with template code stepped over -> axe-core's pass conditions -> findings
# SECURITY: Reads the target's templates as text. It runs no template.

"""The accessibility checks of the FreeMarker and Velocity template checks.

Each check follows the pass conditions of axe-core 4.14.1, which a planned check
of the live track runs on the rendered pages:

- `image-alt`, row T18-04. An `img` passes with an `alt` attribute, even an
  empty one, with `aria-label`, `aria-labelledby`, or a title that is not
  empty, or with the role `none` or `presentation`. An `alt` of only spaces
  fails, as axe-core's `alt-space-value` fails it. axe-core's rules
  `input-image-alt` and `area-alt` add an `input` of type `image` and an `area`
  with `href`, which need alternative text that is not empty.
- `form-label`, row T18-06. An `input`, a `textarea`, or a `select` passes
  with a `label` that wraps it, a `label` whose `for` equals its `id`,
  `aria-label`, `aria-labelledby`, a title, or a presentational role. An `input`
  or a `textarea` also passes with a placeholder. An `input` of type `hidden`,
  `image`, `button`, `submit`, or `reset` needs no label.

A template writes its tags with template code in between, so the check steps
over each interpolation, directive, macro call, and comment. A tag that template
code changes, such as one with `<#if>` or a macro call between its attributes,
or an interpolation in the place of an attribute, gives no finding, since the
check cannot tell which attributes the page gets. A `for` matches an `id` by its
text, so `for="${name}"` matches `id="${name}"`. An element with
`aria-hidden="true"`, `hidden`, or an inline `display: none` is skipped, as axe-core skips a hidden element.

A finding is a tag that axe-core fails as written. A tag without a finding can still fail in a browser: its label
can be empty, its `aria-labelledby` can name no element, or a script can change it.
"""

import re
from dataclasses import dataclass, field

from forepass.core import sarif

IMAGE_ALT = "image-alt"
FORM_LABEL = "form-label"
ROWS = {IMAGE_ALT: "T18-04", FORM_LABEL: "T18-06"}
FREEMARKER = "freemarker"
VELOCITY = "velocity"

_TAG_START = re.compile(r"<([A-Za-z][A-Za-z0-9:-]*)")
_ATTRIBUTE_NAME = re.compile(r"[^\s=>/\"'<]+")
_UNQUOTED_VALUE = re.compile(r"(?:\$\{[^}]*\}|[^\s><])*")
_VELOCITY_DIRECTIVE = re.compile(
    r"#\{?(?:if|elseif|else|end|foreach|set|macro|parse|include|define|evaluate|break|stop)\b"
)
_VELOCITY_CALL = re.compile(r"#\{?[A-Za-z_][\w-]*\}?\s*\(")
_VELOCITY_NAME = re.compile(r"\$!?[A-Za-z_][\w.!()\[\]]*")
_FTL_TAG = ("<#", "</#", "<@", "</@")
_COMMENTS = {FREEMARKER: (("<!--", "-->"), ("<#--", "-->"), ("[#--", "--]")), VELOCITY: (("<!--", "-->"), ("#*", "*#"))}
_NO_LABEL_TYPES = frozenset({"hidden", "image", "button", "submit", "reset"})
_FIELDS = frozenset({"input", "textarea", "select"})


@dataclass(frozen=True)
class Tag:
    """One start tag of a template.

    Attributes:
        name: The tag name, in lowercase.
        attrs: Each attribute, by its lowercase name, with its raw value. A bare attribute has an empty value.
        offset: The offset of the tag in the template.
        dynamic: Whether template code between the attributes may add or change an attribute.
    """

    name: str
    attrs: dict[str, str]
    offset: int
    dynamic: bool


@dataclass
class _Scan:
    tags: list[Tag] = field(default_factory=list)
    wrapped: set[int] = field(default_factory=set)


def check(relative: str, text: str, engine: str, rule_prefix: str) -> list[sarif.Finding]:
    """Returns the accessibility findings of one template.

    Args:
        relative: The template's path, relative to the target root.
        text: The template's text.
        engine: "freemarker" or "velocity".
        rule_prefix: The prefix of the check's rule names, such as "freemarker-template.".
    """
    scanned = _scan(text, engine)
    label_for = {tag.attrs["for"].strip() for tag in scanned.tags if tag.name == "label" and "for" in tag.attrs}
    findings: list[sarif.Finding] = []
    seen: dict[str, int] = {}
    for index, tag in enumerate(scanned.tags):
        if tag.dynamic or _hidden(tag.attrs):
            continue
        own_id = tag.attrs.get("id", "").strip()
        labeled = index in scanned.wrapped or (bool(own_id) and own_id in label_for)
        found = _problem(tag, labeled)
        if found is None:
            continue
        rule, message = found
        key = f"{rule}:{tag.name}:{_identity(tag)}"
        occurrence = seen.get(key, 0)
        seen[key] = occurrence + 1
        findings.append(
            sarif.Finding(
                rule_id=rule_prefix + rule,
                message=message,
                uri=relative,
                start_line=text.count("\n", 0, tag.offset) + 1,
                level="warning",
                fingerprint_key=f"{key}:{occurrence}",
                properties={"forepass/row": ROWS[rule]},
            )
        )
    return findings


def _problem(tag: Tag, labeled: bool) -> tuple[str, str] | None:
    """Returns the rule and the message of a tag that fails a check, or None."""
    attrs = tag.attrs
    input_type = attrs.get("type", "").strip().lower()
    if tag.name == "img":
        if _presentational(attrs):
            return None
        if "alt" in attrs and attrs["alt"] and not attrs["alt"].strip():
            # axe-core's alt-space-value: an alt of only spaces names nothing, and is not an empty alt.
            return IMAGE_ALT, (
                "This image's alt attribute holds only spaces, so a screen reader reads nothing useful. Use alt=\"\""
                " for an image that only decorates the page, or describe the image."
            )
        if "alt" in attrs or _named(attrs):
            return None
        return IMAGE_ALT, (
            "This image has no alternative text, so a screen reader cannot describe it. Add an alt attribute, such"
            ' as alt="" for an image that only decorates the page.'
        )
    if tag.name == "area" and "href" in attrs:
        if _filled(attrs, "alt") or _named(attrs):
            return None
        return IMAGE_ALT, "This image map area has no alternative text, so a screen reader cannot name the link."
    if tag.name == "input" and input_type == "image":
        if _filled(attrs, "alt") or _named(attrs) or labeled:
            return None
        return IMAGE_ALT, "This image button has no alternative text, so a screen reader cannot name the button."
    if tag.name not in _FIELDS or (tag.name == "input" and input_type in _NO_LABEL_TYPES):
        return None
    if "$" in input_type or "{" in input_type:
        # A type that the page fills in may be one that needs no label.
        return None
    placeholder = tag.name != "select" and _filled(attrs, "placeholder")
    if labeled or _named(attrs) or placeholder or _presentational(attrs):
        return None
    return FORM_LABEL, (
        f"This {tag.name} has no label, so a screen reader cannot say what it asks for. Give it a label element whose"
        " for attribute equals its id, wrap it in a label, or give it an aria-label."
    )


def _identity(tag: Tag) -> str:
    """Returns the attribute that names a tag best, for a fingerprint that survives a move."""
    for name in ("id", "name", "src", "href"):
        value = tag.attrs.get(name, "").strip()
        if value:
            return f"{name}={value}"
    return ""


def _filled(attrs: dict[str, str], name: str) -> bool:
    return bool(attrs.get(name, "").strip())


def _named(attrs: dict[str, str]) -> bool:
    return _filled(attrs, "aria-label") or _filled(attrs, "aria-labelledby") or _filled(attrs, "title")


def _presentational(attrs: dict[str, str]) -> bool:
    return attrs.get("role", "").strip().lower() in ("none", "presentation")


def _hidden(attrs: dict[str, str]) -> bool:
    style = re.sub(r"\s+", "", attrs.get("style", "").lower())
    return attrs.get("aria-hidden", "").strip().lower() == "true" or "hidden" in attrs or "display:none" in style


def _scan(text: str, engine: str) -> _Scan:
    """Reads each start tag of a template, and which tags a label wraps."""
    result = _Scan()
    lower = text.lower()
    open_labels = 0
    i = 0
    while i < len(text):
        skipped = _skip_comment(text, i, engine)
        if skipped is not None:
            i = skipped
            continue
        if engine == VELOCITY and text.startswith("##", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
            continue
        if lower.startswith(("<script", "<style"), i):
            closing = "</script" if lower.startswith("<script", i) else "</style"
            end = lower.find(closing, i + 1)
            i = len(text) if end < 0 else end + len(closing)
            continue
        if engine == FREEMARKER and text.startswith(_FTL_TAG, i):
            i = _skip_directive(text, i)
            continue
        if lower.startswith("</label", i):
            open_labels = max(0, open_labels - 1)
            i += len("</label")
            continue
        if text[i] == "<" and i + 1 < len(text) and text[i + 1].isalpha():
            tag, i = _read_tag(text, i, engine)
            result.tags.append(tag)
            if tag.name == "label":
                open_labels += 1
            elif open_labels:
                result.wrapped.add(len(result.tags) - 1)
            continue
        i += 1
    return result


def _skip_comment(text: str, i: int, engine: str) -> int | None:
    """Returns the index after a comment that starts at i, or None when none starts there."""
    for begin, end in _COMMENTS[engine]:
        if text.startswith(begin, i):
            close = text.find(end, i + len(begin))
            return len(text) if close < 0 else close + len(end)
    return None


def _skip_interpolation(text: str, i: int) -> int:
    """Returns the index after the braces that open at i, stepping over nested braces and strings."""
    depth = 0
    quote = ""
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return i


def _skip_directive(text: str, i: int) -> int:
    """Returns the index after an FTL directive or macro call tag at i, such as `<#if a > b>`."""
    quote = ""
    depth = 0
    i += 3 if text.startswith(("</#", "</@"), i) else 2
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif text.startswith("${", i):
            i = _skip_interpolation(text, i + 1)
            continue
        elif c == ">" and depth <= 0:
            return i + 1
        i += 1
    return i


def _skip_velocity_directive(text: str, i: int) -> int:
    """Returns the index after a Velocity directive or macro call at i, with its parenthesized arguments."""
    i += 1
    while i < len(text) and (text[i].isalnum() or text[i] in "_-{}"):
        i += 1
    while i < len(text) and text[i] in " \t":
        i += 1
    if i < len(text) and text[i] == "(":
        depth = 0
        quote = ""
        while i < len(text):
            c = text[i]
            if quote:
                if c == quote:
                    quote = ""
            elif c in "\"'":
                quote = c
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
    return i


def _read_tag(text: str, start: int, engine: str) -> tuple[Tag, int]:
    """Reads the start tag at start, which holds "<" and a letter. Returns the tag and the index after it."""
    match = _TAG_START.match(text, start)
    name = match.group(1).lower() if match else ""
    i = match.end() if match else start + 1
    attrs: dict[str, str] = {}
    dynamic = False
    while i < len(text):
        c = text[i]
        if c == ">":
            return Tag(name, attrs, start, dynamic), i + 1
        if c.isspace() or c == "/":
            i += 1
            continue
        if engine == FREEMARKER and text.startswith(_FTL_TAG, i):
            dynamic = True
            i = _skip_directive(text, i)
            continue
        if text.startswith(("${", "#{"), i):
            # An interpolation in the place of an attribute adds attributes that the check cannot read.
            dynamic = True
            i = _skip_interpolation(text, i + 1)
            continue
        if engine == VELOCITY and c == "$":
            dynamic = True
            if text.startswith("$!{", i):
                i = _skip_interpolation(text, i + 2)
            else:
                found = _VELOCITY_NAME.match(text, i)
                i = found.end() if found else i + 1
            continue
        if engine == VELOCITY and c == "#" and (_VELOCITY_DIRECTIVE.match(text, i) or _VELOCITY_CALL.match(text, i)):
            dynamic = True
            i = _skip_velocity_directive(text, i)
            continue
        if c == "<":
            # A stray "<" ends a broken tag.
            break
        found = _ATTRIBUTE_NAME.match(text, i)
        if not found:
            i += 1
            continue
        attr = found.group(0).lower()
        i = found.end()
        while i < len(text) and text[i].isspace():
            i += 1
        value = ""
        if i < len(text) and text[i] == "=":
            i += 1
            while i < len(text) and text[i].isspace():
                i += 1
            if i < len(text) and text[i] in "\"'":
                value, i = _quoted(text, i)
            elif engine == FREEMARKER and text.startswith(("<#", "<@"), i):
                # A directive in the place of a value writes a value that the check cannot read.
                dynamic = True
                continue
            else:
                unquoted = _UNQUOTED_VALUE.match(text, i)
                value = unquoted.group(0) if unquoted else ""
                i = unquoted.end() if unquoted else i
        attrs.setdefault(attr, value)
    return Tag(name, attrs, start, dynamic), i


def _quoted(text: str, i: int) -> tuple[str, int]:
    """Returns a quoted value that opens at i, and the index after its closing quote."""
    quote = text[i]
    j = i + 1
    while j < len(text) and text[j] != quote:
        if text.startswith("${", j):
            j = _skip_interpolation(text, j + 1)
            continue
        j += 1
    return text[i + 1:j], j + 1
