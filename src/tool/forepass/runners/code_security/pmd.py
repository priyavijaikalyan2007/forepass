# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 4038fbf2-1a1b-4ac9-829f-9c57edf8a668
# Created: 2026

# COMPONENT: ForePassPmdRunner
# PURPOSE: Runs PMD 7.30.0 on the target's Java source with ForePass's rule set, and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassJavaBuild]] [[ForePassCategories]]
# FLOW: code track -> PmdRunner.run -> file list, rule set, classpath -> container -> JSON report -> SARIF
# SECURITY: Scans offline in a hardened container, as a user that is not root, with the target and the build's work
#           folder mounted read only. ForePass writes the rule set, so a rule set file of the target changes nothing.

"""The PMD runner, task #450.

PMD reads Java source, so it runs without a build. ForePass passes its own rule
set: the rules of `categories.PMD_RULES`, each of which serves a taxonomy row.
The setting `pmd_extra_rules` adds other rules, or whole PMD categories.

When the Java build stage compiled the target, PMD gets each built module's
classpath and classes, so its typed rules can resolve the target's types. The
classpath of all modules goes to one run.

PMD reads the files that ForePass lists: each `.java` file in the scan scope,
except a file under a `resources` folder of `src`. Maven and Gradle copy such a
file as a resource and never compile it, so it is a fixture, such as a sample
project of a test.

PMD keeps each violation that a `// NOPMD` comment or a
`@SuppressWarnings("PMD...")` annotation hides in its report, as suppressed. The
default inline mode drops those. The modes "forepass" and "never" report them.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from forepass.core import configuration, container, line_keys, process, prose, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_inputs, scan_scope
from forepass.runners.code_security import java_build

TOOL_ID = "pmd"
PMD_VERSION = "7.30.0"
_MOUNT = "/src"
_WORK = "/work"
_RULESET = "pmd-rules.xml"
_FILE_LIST = "pmd-files.txt"
_CLASSPATH = "pmd-classpath.txt"
_INFO_URI = "https://docs.pmd-code.org/pmd-doc-7.30.0/pmd_rules_java.html"
_TIMEOUT_SECONDS = 3600.0
# PMD resolves the platform's own types from a JDK of the image, and warns when the classpath does not name it. A run
# over a module of Java 22 to 25 uses JDK 25 (#476).
_JRT = "lib/jrt-fs.jar"
# PMD's exit codes: 0 with no violation, 4 with violations, and 5 when a file did not parse. Other codes mean PMD
# did not run, such as 1 for an error and 2 for a bad command line.
_REPORTED_EXITS = (0, 4, 5)
# A Java file under a resources folder of src: Maven and Gradle copy it, and never compile it.
_RESOURCE = re.compile(r"(^|/)src/[^/]+/resources/")

# The rules whose finding is a defect for certain when it fires: the code cannot do what it says. They are errors,
# so a new one fails a run. Each other rule is a warning, or a note in a note category, per decision D33. EqualsNull
# is a warning, because a test of the equals contract calls `equals(null)` on purpose. DoubleCheckedLocking is a
# warning, because the idiom is safe for an object whose fields are all final, per JLS 17.5. CollectionTypeMismatch
# is a warning, because equals can hold across unrelated classes, as List.equals does for two kinds of list.
ERROR_RULES = frozenset(
    {
        "BrokenNullCheck",
        "ClassCastExceptionWithToArray",
        "ComparisonWithNaN",
        "IdempotentOperations",
        "JumbledIncrementer",
        "MisplacedNullCheck",
        "ReturnFromFinallyBlock",
    }
)

# PMD's own default for CloseResource's allowedResourceMethodPatterns, from CloseResourceRule in pmd-java 7.30.0.
# Setting the property replaces PMD's default, so ForePass repeats it. Servlet containers own these streams, and a
# Mockito mock holds no resource.
PMD_ALLOWED_METHODS = (
    *(
        f"{package}.{owner}#{method}()"
        for package in ("javax.servlet", "jakarta.servlet")
        for owner, method in (
            ("ServletRequest", "getReader"),
            ("ServletResponse", "getWriter"),
            ("ServletResponse", "getOutputStream"),
            ("http.HttpServletRequest", "getReader"),
            ("http.HttpServletResponse", "getWriter"),
            ("http.HttpServletResponse", "getOutputStream"),
        )
    ),
    "org.mockito.Mockito#mock(_*)",
)

# The methods whose result a framework owns and closes, so the caller must not close it. Each entry comes from the API
# and its source, not from a count of findings. Keycloak 26.8.3 and Jakarta RESTful Web Services 3.1.0 are the sources:
# - The session of a request: Keycloak's CloseSessionFilter closes it when the request ends, through
#   TransactionalSessionHandler.close. DefaultKeycloakSession.close throws on a second close.
# - The session of an event: the code that sends the event owns it. Every Keycloak event extends ProviderEvent.
# - The entity manager of JpaConnectionProvider: DefaultJpaConnectionProvider.close closes it, and the session closes
#   each provider.
# - A page of LoginFormsProvider, and the redirect of performLogin: Keycloak sends each response to the browser.
# - A response from ResponseBuilder.build: it is an outgoing response with no entity input stream. Response.close is
#   for a response with an unread entity input stream, "typical for client-side scenarios".
FOREPASS_ALLOWED_METHODS = (
    "org.keycloak.authentication.AbstractAuthenticationFlowContext#getSession()",
    "org.keycloak.authentication.RequiredActionContext#getSession()",
    "org.keycloak.provider.ProviderEvent#getKeycloakSession()",
    "org.keycloak.utils.KeycloakSessionUtil#getKeycloakSession()",
    "org.keycloak.connections.jpa.JpaConnectionProvider#getEntityManager()",
    "org.keycloak.forms.login.LoginFormsProvider#_(_*)",
    "org.keycloak.broker.provider.UserAuthenticationIdentityProvider#performLogin(_)",
    "jakarta.ws.rs.core.Response.ResponseBuilder#build()",
    "javax.ws.rs.core.Response.ResponseBuilder#build()",
)

# The methods that release a thread pool besides close(). The Javadoc of java.util.concurrent.ExecutorService in Java
# 21 says: "An unused ExecutorService should be shut down to allow reclamation of its resources." PMD 7.30.0 matches a
# close target by the method's name alone, in CloseResourceRule.isCloseTargetMethodCall, whatever the type. So a
# shutdown() of another class, which may only set a flag, would hide an unclosed stream (#509). ForePass counts a
# shutdown only for a thread pool: a second CloseResource checks the thread pools with these targets, and ForePass
# drops each finding of the first one on a thread pool.
CLOSE_TARGETS = ("shutdown", "shutdownNow")
# The thread pool types of java.util.concurrent. Each one is an ExecutorService.
EXECUTOR_TYPES = (
    "java.util.concurrent.ExecutorService",
    "java.util.concurrent.ScheduledExecutorService",
    "java.util.concurrent.ThreadPoolExecutor",
    "java.util.concurrent.ScheduledThreadPoolExecutor",
    "java.util.concurrent.ForkJoinPool",
)
# The name of the second CloseResource in the rule set. Its findings report as CloseResource. PMD drops a second rule
# of the same name, so the name differs.
EXECUTOR_RULE = "CloseResourceExecutor"
# PMD matches an annotation by the rule's name, so @SuppressWarnings("PMD.CloseResource") would not hide a thread pool
# finding of the second check. This XPath of PMD's violationSuppressXPath property honors that value too, on the
# variable, the method, or the class. PMD reports such a violation as suppressed, with the suppression type XPath.
EXECUTOR_SUPPRESS_XPATH = (
    "ancestor::*/ModifierList/Annotation[pmd-java:typeIs('java.lang.SuppressWarnings')]"
    "//StringLiteral[@ConstValue='PMD.CloseResource']"
)
# An XPath rule that reports the place of each thread pool variable, and of each assignment to one. ForePass drops each
# violation of the first CloseResource at such a place, reported or hidden, since the second check holds it. No
# violation of this rule reaches a report. PMD hides one where an annotation hides each rule, and lists it as
# suppressed, so its place stays.
POOL_PROBE_RULE = "ForePassThreadPoolProbe"

# The rule properties that ForePass sets. An empty catch block with a comment explains itself. CloseResource checks
# PMD's default types and skips each method whose result a framework owns.
RULE_PROPERTIES = {
    "EmptyCatchBlock": {"allowCommentedBlocks": "true"},
    "CloseResource": {
        "types": ",".join(configuration.PMD_CLOSE_RESOURCE_TYPES),
        "allowedResourceMethodPatterns": ",".join((*PMD_ALLOWED_METHODS, *FOREPASS_ALLOWED_METHODS)),
    },
}

# PMD names a category in its report by a title. Its documentation link names the category file.
_CATEGORY_TITLES = {
    "Best Practices": "bestpractices",
    "Code Style": "codestyle",
    "Design": "design",
    "Documentation": "documentation",
    "Error Prone": "errorprone",
    "Multithreading": "multithreading",
    "Performance": "performance",
    "Security": "security",
}
_CATEGORY_LINK = re.compile(r"pmd_rules_java_(?P<category>[a-z]+)\.html")


def rule_set(
    extra: tuple[str, ...] = (),
    close_resource_types: tuple[str, ...] | None = None,
    allowed_methods: tuple[str, ...] = (),
) -> str:
    """Returns ForePass's PMD rule set: the default rules, then each extra rule or category of the setting.

    Args:
        extra: The entries of the setting pmd_extra_rules.
        close_resource_types: The types of the setting pmd_close_resource_types, or None for the default.
        allowed_methods: The entries of the setting pmd_close_resource_allowed_methods, after ForePass's own.
    """
    properties = {name: dict(values) for name, values in RULE_PROPERTIES.items()}
    if close_resource_types is not None:
        properties["CloseResource"]["types"] = ",".join(close_resource_types)
    if allowed_methods:
        base_methods = (*PMD_ALLOWED_METHODS, *FOREPASS_ALLOWED_METHODS)
        methods = tuple(dict.fromkeys((*base_methods, *allowed_methods)))
        properties["CloseResource"]["allowedResourceMethodPatterns"] = ",".join(methods)
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<ruleset name="forepass" xmlns="http://pmd.sourceforge.net/ruleset/2.0.0"'
        ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
        ' xsi:schemaLocation="http://pmd.sourceforge.net/ruleset/2.0.0'
        ' https://pmd.sourceforge.io/ruleset_2_0_0.xsd">',
        "  <description>The rules that ForePass runs. ForePass writes this file for each run.</description>",
    ]
    pools = _executor_types(close_resource_types)
    for name, (pmd_category, _row) in sorted(categories.PMD_RULES.items()):
        lines.append(_rule_line(f"category/java/{pmd_category}.xml/{name}", properties.get(name)))
        if name == "CloseResource" and pools:
            executor = {
                "types": ",".join(pools),
                "closeTargets": ",".join(CLOSE_TARGETS),
                "allowedResourceMethodPatterns": properties[name]["allowedResourceMethodPatterns"],
                "violationSuppressXPath": EXECUTOR_SUPPRESS_XPATH,
            }
            lines.append(_rule_line(f"category/java/{pmd_category}.xml/{name}", executor, EXECUTOR_RULE))
            lines.extend(_probe_lines(pools))
    defaults = {name: pmd_category for name, (pmd_category, _row) in categories.PMD_RULES.items()}
    for entry in extra:
        pmd_category, _, name = entry.partition("/")
        if name:
            if defaults.get(name) != pmd_category:
                lines.append(_rule_line(f"category/java/{pmd_category}.xml/{name}", None))
            continue
        # A whole category, without the default rules that it holds, so each of them runs once, with its properties.
        excluded = sorted(rule for rule, owner in defaults.items() if owner == pmd_category)
        lines.append(f"  <rule ref={quoteattr(f'category/java/{pmd_category}.xml')}>")
        lines.extend(f"    <exclude name={quoteattr(rule)}/>" for rule in excluded)
        lines.append("  </rule>")
    lines.append("</ruleset>")
    return "\n".join(lines) + "\n"


def _probe_lines(pools: tuple[str, ...]) -> list[str]:
    """Returns the rule that reports the place of each variable of the thread pool types."""
    test = " or ".join(f"pmd-java:typeIs('{name}')" for name in pools)
    # PMD places a violation on a variable's declaration, or on an assignment to it that loses the first object.
    xpath = f"//VariableId[{test}] | //AssignmentExpression[*[1][{test}]]"
    return [
        f'  <rule name="{POOL_PROBE_RULE}" language="java" message="A thread pool variable"'
        ' class="net.sourceforge.pmd.lang.rule.xpath.XPathRule">',
        "    <description>ForePass reads the place of each thread pool variable.</description>",
        "    <priority>5</priority>",
        f"    <properties><property name=\"xpath\"><value>{escape(xpath)}</value></property>"
        "</properties>",
        "  </rule>",
    ]


def _executor_types(close_resource_types: tuple[str, ...] | None) -> tuple[str, ...]:
    """Returns the thread pool types that the second CloseResource checks, within the types of the user's setting.

    Every thread pool is an AutoCloseable, so the default types and a setting that holds AutoCloseable or
    ExecutorService check each one. A setting that names other types only checks no thread pool.
    """
    types = close_resource_types if close_resource_types is not None else configuration.PMD_CLOSE_RESOURCE_TYPES
    if "java.lang.AutoCloseable" in types or EXECUTOR_TYPES[0] in types:
        return (EXECUTOR_TYPES[0],)
    return tuple(name for name in types if name in EXECUTOR_TYPES)


def _rejected_rules(stderr: str, extra: tuple[str, ...] | list[str]) -> list[str]:
    """Returns each entry of pmd_extra_rules whose rule or category PMD's error names.

    The result holds only the user's own entries, so no text of PMD's error reaches a report (#513).
    """
    return [entry for entry in extra if (entry.rpartition("/")[2] or entry) in stderr]


def _rule_line(ref: str, properties: dict[str, str] | None, name: str | None = None) -> str:
    named = f" name={quoteattr(name)}" if name else ""
    if not properties:
        return f"  <rule ref={quoteattr(ref)}{named}/>"
    values = "".join(
        f"<property name={quoteattr(key)} value={quoteattr(value)}/>" for key, value in sorted(properties.items())
    )
    return f"  <rule ref={quoteattr(ref)}{named}><properties>{values}</properties></rule>"


def java_files(root: Path, scope: scan_scope.ScanScope) -> tuple[list[str], int]:
    """Returns the Java files for PMD, and how many it leaves out because they sit under a resources folder."""
    files, resources = [], 0
    for relative in scan_scope.scoped_files(root, scope):
        if not relative.endswith(".java") or any(char in relative for char in "\n\r"):
            continue
        if _RESOURCE.search(relative):
            resources += 1
            continue
        files.append(relative)
    return files, resources


@dataclass(frozen=True)
class Report:
    """The parts of PMD's JSON report that ForePass reads."""

    findings: list[sarif.Finding]
    suppressed: int
    unparsed: list[str]
    configuration_errors: list[str]
    readable: bool = True


def to_findings(
    stdout: str,
    source_root: Path | None,
    honor_in_source: bool = True,
    note_categories: frozenset[str] = categories.NOTE_CATEGORIES,
) -> Report:
    """Converts PMD's JSON report into findings.

    Args:
        stdout: PMD's standard output, its JSON report.
        source_root: The target root, read to key each finding on its source line. None keeps no key.
        honor_in_source: Whether to drop a violation that a NOPMD comment or a suppression annotation hides.
        note_categories: The categories reported as notes.
    """
    try:
        report = json.loads(stdout)
    except json.JSONDecodeError:
        return Report([], 0, [], [], readable=False)
    if not isinstance(report, dict) or not isinstance(report.get("files"), list):
        return Report([], 0, [], [], readable=False)
    category_map = categories.CategoryMap()
    files, hidden = _without_pools(report.get("files"), report.get("suppressedViolations"))
    findings = list(_violations(files, category_map, note_categories, ""))
    suppressed = list(_violations(hidden, category_map, note_categories, "suppressed"))
    if not honor_in_source:
        findings.extend(suppressed)
    unparsed = [
        str(item.get("filename", "")).removeprefix(_MOUNT + "/").lstrip("/")
        for item in _records(report.get("processingErrors"))
        if item.get("filename")
    ]
    configuration_errors = [
        f"{item.get('rule', '?')} ({item.get('message', '')})" for item in _records(report.get("configurationErrors"))
    ]
    return Report(line_keys.with_line_keys(findings, source_root), len(suppressed), unparsed, configuration_errors)


def _without_pools(files: object, hidden: object) -> tuple[list[dict], list[dict]]:
    """Returns PMD's violations and suppressed violations without the probe's and the first check's on a pool.

    The second CloseResource holds each thread pool variable, so a violation of the first one at a place that the
    probe reports goes, reported or hidden.
    """
    places = {
        (record.get("filename"), violation.get("beginline"), violation.get("begincolumn"))
        for group in (files, hidden)
        for record in _records(group)
        for violation in _records(record.get("violations"))
        if violation.get("rule") == POOL_PROBE_RULE
    }

    def kept(group: object) -> list[dict]:
        return [
            {
                **record,
                "violations": [
                    violation
                    for violation in _records(record.get("violations"))
                    if violation.get("rule") != POOL_PROBE_RULE
                    and not (
                        violation.get("rule") == "CloseResource"
                        and (record.get("filename"), violation.get("beginline"), violation.get("begincolumn"))
                        in places
                    )
                ],
            }
            for record in _records(group)
        ]

    return kept(files), kept(hidden)


def _records(value: object) -> list[dict]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _violations(files: object, category_map: categories.CategoryMap, note_categories: frozenset[str], kind: str):
    for record in _records(files):
        uri = str(record.get("filename", "")).removeprefix(_MOUNT + "/").lstrip("/")
        for violation in _records(record.get("violations")):
            name = str(violation.get("rule", ""))
            # The thread pool check is one more instance of CloseResource, so its findings are CloseResource's.
            name = "CloseResource" if name == EXECUTOR_RULE else name
            pmd_category = _category_of(violation)
            if not uri or not name or pmd_category is None:
                continue
            rule_id = f"{categories.PMD_RULE_PREFIX}{pmd_category}.{name}"
            level = "error" if name in ERROR_RULES else "warning"
            if category_map.category_of(TOOL_ID, rule_id) in note_categories:
                level = "note"
            message = str(violation.get("description", "")).strip() or name
            if kind:
                nopmd = violation.get("suppressiontype") == "nopmd"
                how = "a NOPMD comment" if nopmd else "a @SuppressWarnings annotation"
                message += f" PMD reported it as suppressed by {how}, which this inline mode does not honor."
            line = violation.get("beginline")
            yield sarif.Finding(
                rule_id=rule_id,
                message=message,
                uri=uri,
                start_line=line if isinstance(line, int) and line > 0 else None,
                level=level,
                # PMD names the page of its rule in externalInfoUrl (#514).
                properties=sarif.help_properties(violation.get("externalInfoUrl"), "docs.pmd-code.org"),
            )


def _category_of(violation: dict) -> str | None:
    """Returns the PMD category file of a violation, such as "errorprone"."""
    link = _CATEGORY_LINK.search(str(violation.get("externalInfoUrl", "")))
    if link is not None:
        return link.group("category")
    return _CATEGORY_TITLES.get(str(violation.get("ruleset", "")))


class PmdRunner:
    """Runs PMD on the target's Java source, from a self-built image."""

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
        build: java_build.JavaBuildStage | None = None,
    ) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner
        self._build = build

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Runs PMD on the target's Java files and returns the result."""
        try:
            locked = self._lock.get(TOOL_ID)
            extra = self._config.pmd_extra_rules()
        except ForePassError as error:
            return _result(base.RunnerStatus.SKIPPED, f"PMD did not run: {error}")
        root = context.target_path.resolve()
        files, resources = java_files(root, context.scope)
        if not files:
            return base.no_input(_result(base.RunnerStatus.SKIPPED, "The target has no Java file, so PMD did not run."))

        mounts = [container.Mount(source=root, target=_MOUNT, read_only=True)]
        rules = rule_set(
            extra, self._config.pmd_close_resource_types(), self._config.pmd_close_resource_allowed_methods()
        )
        scan_inputs.write(context.layout, _RULESET, rules)
        # PMD splits each line of its file list at commas, so a path with a comma goes on the command line instead.
        listed = [path for path in files if "," not in path]
        inputs = scan_inputs.write(context.layout, _FILE_LIST, "".join(f"{_MOUNT}/{path}\n" for path in listed))
        command = [
            "check",
            "--rulesets", scan_inputs.container_path(_RULESET),
            "--file-list", scan_inputs.container_path(_FILE_LIST),
            "--relativize-paths-with", _MOUNT,
            "--format", "json",
            "--show-suppressed",
            "--no-cache",
            "--no-progress",
            "--encoding", "UTF-8",
        ]
        built, build_note = self._built_modules(context)
        jdk = java_build.newest_jdk(built[1]) if built else min(java_build.JDK_HOMES)
        if built:
            build, modules = built
            entries = [
                build.container_path(path)
                for module in modules
                for path in (module.classes, *module.classpath)
                if path is not None
            ]
            entries = list(dict.fromkeys(entries)) + [f"{java_build.JDK_HOMES[jdk]}/{_JRT}"]
            scan_inputs.write(context.layout, _CLASSPATH, "".join(f"{entry}\n" for entry in entries))
            command += ["--aux-classpath", f"file:{scan_inputs.container_path(_CLASSPATH)}"]
            mounts.append(container.Mount(source=build.workdir, target=_WORK, read_only=True))
        commas = [f"{_MOUNT}/{path}" for path in files if "," in path]
        if commas:
            command += ["--", *commas]
        argv = container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=command,
            mounts=[*mounts, inputs, *base.scope_masks(context, _MOUNT)],
            network=container.NETWORK_NONE,
            workdir=container.CONTAINER_TMP,
            env={
                **container.TMP_HOME_ENV,
                **java_build.jdk_env(jdk),
                "PMD_JAVA_DISABLE_AUX_CLASSPATH_WARNINGS": "true",
            },
        )
        try:
            result = self._command_runner.run(argv, timeout=_TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return _result(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return _result(base.RunnerStatus.FAILED, str(error))

        if result.exit_code not in _REPORTED_EXITS:
            if base.image_missing(result.stderr):
                return _result(
                    base.RunnerStatus.SKIPPED, "The PMD image is not built. Build it with containers/pmd/build.sh."
                )
            detail = base.exit_detail(result.exit_code)
            message = f"PMD did not run: {detail}."
            rejected = _rejected_rules(result.stderr, extra)
            if rejected:
                message += (f" Its error names {len(rejected)} entry(s) of the setting pmd_extra_rules, which PMD"
                            f" may not know: {', '.join(rejected)}.")
            return _result(base.RunnerStatus.FAILED, message)

        report = to_findings(
            result.stdout,
            root,
            honor_in_source=base.honors_tool_comments(context),
            note_categories=self._config.note_categories(),
        )
        if not report.readable:
            detail = base.exit_detail(result.exit_code)
            return _result(base.RunnerStatus.FAILED, f"PMD wrote no report that ForePass can read: {detail}")
        rules = len(categories.PMD_RULES)
        message = (
            f"PMD {PMD_VERSION} read {len(files)} Java file(s) with {rules} default rule(s)"
            f"{' and the setting pmd_extra_rules' if extra else ''}, and reported {len(report.findings)} finding(s)."
        )
        if built:
            message += f" It resolved types with the classpath of {len(built[1])} built module(s)."
        else:
            message += f" {build_note} So the rules that need the target's types know only the JDK's."
        if resources:
            message += f" It omitted {resources} Java file(s) under a resources folder, which no build compiles."
        if report.suppressed:
            verb = "honored" if base.honors_tool_comments(context) else "reported"
            message += f" It {verb} {report.suppressed} violation(s) that a NOPMD comment or an annotation suppressed."
        if report.unparsed:
            shown = ", ".join(repr(name) for name in report.unparsed[:3])
            message += f" It could not parse {len(report.unparsed)} file(s): {shown}."
        if report.configuration_errors:
            # PMD runs the other rules when one rule lacks a property, such as LoosePackageCoupling in "design".
            shown = prose.sentences(f"PMD said: {item[:200]}" for item in report.configuration_errors[:3])
            message += (
                f" {len(report.configuration_errors)} rule(s) did not run, because they need a property that"
                f" ForePass does not set. {shown}"
            )
        log = sarif.build_log(TOOL_ID, report.findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=frozenset(report.unparsed))

    def _built_modules(self, context: base.RunnerContext) -> tuple[tuple | None, str]:
        """Returns the build and its compiled modules, or None and why there are none."""
        if self._build is None:
            return None, "No Java build ran."
        build = self._build.result(context)
        modules = build.built_modules
        if build.path == "none":
            return None, "No Java build ran."
        if not modules or build.workdir is None:
            return None, "The Java build compiled no module."
        return (build, modules), ""


def _result(status: base.RunnerStatus, message: str) -> base.RunnerResult:
    """Returns a result with no SARIF."""
    return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=None, message=message)
