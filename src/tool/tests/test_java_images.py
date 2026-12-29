# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 223298e2-f65a-4ef1-97fe-f9ddc9bf4981
# Created: 2026

# COMPONENT: ForePassJavaImageTests
# PURPOSE: Runs the self-built Java tool images on planted code, and checks ForePass's rule lists against them.
# RELATES: [[ForePassPmdRunner]] [[ForePassCategories]]
# FLOW: pytest -> planted targets -> real container runs -> results
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1, offline, on planted code under pytest's temporary folder.

import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.normalizer import categories
from forepass.runners import base, scan_scope
from forepass.runners.code_security import java_build, pmd

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the image tests."
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
_NS = {"r": "http://pmd.sourceforge.net/ruleset/2.0.0"}


def _pmd_rule_files() -> dict[str, str]:
    """Returns the text of each Java category file in the pinned PMD image."""
    script = (
        "cd /tmp && jar xf /opt/pmd/lib/pmd-java-7.30.0.jar category/java"
        " && for f in category/java/*.xml; do printf '@@%s\\n' \"$f\"; cat \"$f\"; done"
    )
    done = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "--entrypoint", "sh",
         _LOCK.get("pmd").source, "-c", script],
        capture_output=True, text=True, check=True,
    )
    parts = re.split(r"^@@category/java/([a-z]+)\.xml\n", done.stdout, flags=re.M)
    return {parts[index]: parts[index + 1] for index in range(1, len(parts) - 1, 2)}


def test_each_default_pmd_rule_is_in_the_pinned_image_and_not_deprecated() -> None:
    files = _pmd_rule_files()
    assert set(files) >= {"errorprone", "multithreading", "security", "performance", "bestpractices"}
    for name, (pmd_category, _row) in categories.PMD_RULES.items():
        root = ET.fromstring(files[pmd_category])
        rule = next((item for item in root.findall("r:rule", _NS) if item.get("name") == name), None)
        assert rule is not None, f"{pmd_category}/{name}"
        assert rule.get("ref") is None and rule.get("deprecated") != "true", name


def test_the_pmd_image_reports_planted_defects(tmp_path: Path) -> None:
    target = tmp_path / "t"
    for name, text in {
        "src/main/java/p/A.java": (
            "package p;\n"
            "public class A {\n"
            "    boolean f(String s) { return s.equals(null); }\n"
            "    void g() { try { Integer.parseInt(\"1\"); } catch (NumberFormatException e) { } }\n"
            "    void h() { try { Integer.parseInt(\"1\"); } catch (NumberFormatException e) { } }"
            " // NOPMD - planted\n"
            "    void i() { try { Integer.parseInt(\"1\"); } catch (NumberFormatException e) {\n"
            "        // a comment explains the empty block\n"
            "    } }\n"
            "    void j() { System.out.println(\"x\"); }\n"
            "}\n"
        ),
        "src/main/java/p/B.java": "package p;\npublic class B { void f( { }\n",
        "src/main/java/a,b/D.java": "class D { boolean f(String s) { return s.equals(null); } }\n",
        "src/test/resources/fixture/src/main/java/C.java": (
            "class C { boolean f(String s) { return s.equals(null); } }\n"
        ),
    }.items():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_text(text, encoding="utf-8")
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")

    def run(raw: dict, mode: str = "always") -> base.RunnerResult:
        context = base.RunnerContext(
            target_path=target, layout=layout, scope=scan_scope.ScanScope(), inline_suppressions=mode
        )
        return pmd.PmdRunner(_LOCK, Configuration(raw=raw), process.SubprocessRunner()).run(context)

    def found(result: base.RunnerResult) -> list[tuple[str, int, str]]:
        return sorted(
            (item["ruleId"], item["locations"][0]["physicalLocation"]["region"]["startLine"], item["level"])
            for item in result.sarif["runs"][0]["results"]
        )

    result = run({})
    assert result.status is base.RunnerStatus.RAN, result.message
    assert found(result) == [
        ("pmd.errorprone.EmptyCatchBlock", 4, "warning"),
        ("pmd.errorprone.EqualsNull", 1, "warning"),
        ("pmd.errorprone.EqualsNull", 3, "warning"),
    ]
    assert "could not parse 1 file(s): 'src/main/java/p/B.java'" in result.message
    assert "omitted 1 Java file(s) under a resources folder" in result.message
    assert "honored 1 violation(s)" in result.message
    strict = run({}, mode="never")
    assert ("pmd.errorprone.EmptyCatchBlock", 5, "warning") in found(strict)
    extra = run({"pmd_extra_rules": ["bestpractices/SystemPrintln"]})
    assert ("pmd.bestpractices.SystemPrintln", 9, "note") in found(extra)
    misspelled = run({"pmd_extra_rules": ["bestpractices/SystemPrintn"]})
    assert misspelled.status is base.RunnerStatus.FAILED and "SystemPrintn" in misspelled.message
    design = run({"pmd_extra_rules": ["design"]})
    assert design.status is base.RunnerStatus.RAN and "LoosePackageCoupling" in design.message


# The fixture of review row 0003.2 (#509): an annotation whose "(" is on the next line, an annotation in a comment,
# and a NOPMD marker in a string. The trailing NOPMD comment on an empty catch block is a real one, as a control.
_SUPPRESSED_JAVA = (
    "package p;\n"
    "public class S {\n"
    "    @SuppressWarnings\n"
    "    (\"PMD.UnusedPrivateMethod\")\n"
    "    private void unused() {}\n"
    "    // @SuppressWarnings(\"unused\")\n"
    "    String note() { return \"// NOPMD\"; }\n"
    "    void g() { try { Integer.parseInt(\"1\"); } catch (NumberFormatException e) { } } // NOPMD - reviewed\n"
    "}\n"
)


@pytest.mark.parametrize("mode", ["always", "forepass", "never"])
def test_pmd_and_the_suppression_scan_agree_on_a_java_annotation(tmp_path: Path, mode: str) -> None:
    from forepass.runners import suppression_comments

    target = tmp_path / "t"
    (target / "src/main/java/p").mkdir(parents=True)
    (target / "src/main/java/p/S.java").write_text(_SUPPRESSED_JAVA, encoding="utf-8")
    context = base.RunnerContext(
        target_path=target, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1"),
        scope=scan_scope.ScanScope(), inline_suppressions=mode,
    )
    result = pmd.PmdRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner()).run(context)
    assert result.status is base.RunnerStatus.RAN, result.message
    found = sorted(
        (item["ruleId"].rpartition(".")[2], item["locations"][0]["physicalLocation"]["region"]["startLine"])
        for item in result.sarif["runs"][0]["results"]
    )
    if mode == "always":
        # PMD honors the annotation and the comment, so the run reports neither and counts two honored suppressions.
        assert found == [] and "honored 2 violation(s)" in result.message
    else:
        assert found == [("EmptyCatchBlock", 8), ("UnusedPrivateMethod", 5)]
    # The suppression runner finds the real annotation, on its own line, and the real comment, and neither example.
    comments = suppression_comments.SuppressionCommentRunner().run(context)
    audit = sorted(
        (item["locations"][0]["physicalLocation"]["region"]["startLine"], item["ruleId"])
        for item in comments.sarif["runs"][0]["results"]
    )
    assert audit == [(3, suppression_comments.RULE_ID), (8, suppression_comments.RULE_ID)]


# Each error rule's true case carries "// TRUE <rule>". Each other method is a near miss that must not fire. A
# "// WARNING <rule>" line is a case that a rule reports as a warning, because the code can work: an immutable object,
# or two kinds of list that equals compares by their elements.
_ERROR_CASES = (
    'package p;\n'
    '\n'
    'import java.util.ArrayList;\n'
    'import java.util.LinkedList;\n'
    'import java.util.List;\n'
    'import org.lib.Bar;\n'
    'import org.lib.Foo;\n'
    '\n'
    'public class E {\n'
    '    private Object cached;\n'
    '    private String text;\n'
    '    private volatile Object safe;\n'
    '    private int x;\n'
    '\n'
    '    boolean broken(String s) { return s != null || s.length() > 0; } // TRUE BrokenNullCheck\n'
    '    boolean fine(String s) { return s != null && s.length() > 0; }\n'
    '    boolean misplaced(String s) { return s.length() > 0 && s != null; } // TRUE MisplacedNullCheck\n'
    '    boolean nan(double d) { return d == Double.NaN; } // TRUE ComparisonWithNaN\n'
    '    boolean notNan(double d) { return Double.isNaN(d); }\n'
    '    void jumbled() {\n'
    '        for (int i = 0; i < 3; i++) {\n'
    '            for (int j = 0; j < 3; i++) { } // TRUE JumbledIncrementer\n'
    '        }\n'
    '    }\n'
    '    void nested() { for (int i = 0; i < 3; i++) { for (int j = 0; j < 3; j++) { } } }\n'
    '    Integer[] cast(List<Integer> list) {\n'
    '        return (Integer[]) list.toArray(); // TRUE ClassCastExceptionWithToArray\n'
    '    }\n'
    '    Integer[] typed(List<Integer> list) { return list.toArray(new Integer[0]); }\n'
    '    boolean mismatch(List<String> names) {\n'
    '        return names.contains(Integer.valueOf(1)); // WARNING CollectionTypeMismatch\n'
    '    }\n'
    '    boolean match(List<String> names) { return names.contains("a"); }\n'
    '    boolean lists(List<ArrayList<String>> all, LinkedList<String> b) {\n'
    '        return all.contains(b); // WARNING CollectionTypeMismatch\n'
    '    }\n'
    '    boolean unknown(List<Foo> foos, Bar bar) { return foos.contains(bar); }\n'
    '    boolean unknownObject(List<Foo> foos, Object o) { return foos.contains(o); }\n'
    '    void same() { x = x; } // TRUE IdempotentOperations\n'
    '    void set(int x) { this.x = x; }\n'
    '    int fin() { try { return 1; } finally { return 2; } } // TRUE ReturnFromFinallyBlock\n'
    '    int tryReturn() { try { return 1; } finally { x++; } }\n'
    '    void lambdaInFinally() { try { x++; } finally { Runnable r = () -> { return; }; r.run(); } }\n'
    '    int anonInFinally() { try { return 1; } finally { new Object() { int f() { return 3; } }.f(); } }\n'
    '    Object dcl() { // WARNING DoubleCheckedLocking\n'
    '        if (cached == null) { synchronized (this) { if (cached == null) { cached = new Object(); } } }\n'
    '        return cached;\n'
    '    }\n'
    '    Object dclVolatile() {\n'
    '        if (safe == null) { synchronized (this) { if (safe == null) { safe = new Object(); } } }\n'
    '        return safe;\n'
    '    }\n'
    '    String lazyText(int n) { // WARNING DoubleCheckedLocking\n'
    '        if (text == null) { synchronized (this) { if (text == null) { text = "v" + n; } } }\n'
    '        return text;\n'
    '    }\n'
    '}\n'
)


# The default rules that never fired on the eight public projects, other than the error rules. A planted case shows
# that each of them fires in the pinned image. A marker can name two rules, when both apply to one line.
_NEVER_FIRED_MAIN = (
    'package p;\n'
    '\n'
    'import java.math.BigDecimal;\n'
    'import javax.crypto.spec.IvParameterSpec;\n'
    'import javax.crypto.spec.SecretKeySpec;\n'
    'import org.apache.commons.fileupload.FileItem;\n'
    'import sun.misc.Unsafe; // TRUE UnsupportedJdkApiUsage\n'
    '\n'
    'public class F {\n'
    '    Unsafe unsafe() { return null; }\n'
    '    private static F instance;\n'
    '\n'
    '    void fin() throws Throwable { finalize(); } // TRUE AvoidCallingFinalize\n'
    '    BigDecimal dec() { return new BigDecimal(0.1); } // TRUE AvoidDecimalLiteralsInBigDecimalConstructor\n'
    '    int unary(int a) { return - -a; } // TRUE AvoidMultipleUnaryOperators\n'
    '    void floats() { for (float f = 0; f < 1; f += 0.1f) { } } // TRUE DontUseFloatTypeForLoopIndices\n'
    '    protected void finalize(int a) { } // TRUE FinalizeOverloaded\n'
    '    void F() { } // TRUE MethodWithSameNameAsEnclosingClass\n'
    "    StringBuffer buffer() { return new StringBuffer('c'); } // TRUE StringBufferInstantiationWithChar\n"
    '    int hashcode() { return 1; } // TRUE SuspiciousHashcodeMethodName\n'
    '    void always() { if (true) { unary(1); } } // TRUE UnconditionalIfStatement\n'
    '    void label() { unused: for (int i = 0; i < 1; i++) { } } // TRUE UnusedLabel\n'
    '    byte[] upload(FileItem item) { return item.get(); } // TRUE UseIOStreamsWithApacheCommonsFileItem\n'
    '    synchronized void wake() { notify(); } // TRUE UseNotifyAllInsteadOfNotify\n'
    '    static F get() {\n'
    '        if (instance == null) { instance = new F(); } // TRUE NonThreadSafeSingleton\n'
    '        return instance;\n'
    '    }\n'
    '    void sw(int a) {\n'
    '        switch (a) {\n'
    '            case 1: unary(1); break;\n'
    '            other: unary(2); // TRUE NonCaseLabelInSwitch UnusedLabel\n'
    '        }\n'
    '    }\n'
    '    byte[] key() throws Exception {\n'
    '        SecretKeySpec spec = new SecretKeySpec("0123456789abcdef".getBytes(), "AES"); // TRUE HardCodedCryptoKey\n'
    '        return spec.getEncoded();\n'
    '    }\n'
    '    void iv() {\n'
    '        byte[] iv = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}; // TRUE InsecureCryptoIv\n'
    '        new IvParameterSpec(iv);\n'
    '    }\n'
    '}\n'
    '\n'
    'class G {\n'
    '    public Object clone() throws CloneNotSupportedException { // TRUE CloneMethodMustImplementCloneable\n'
    '        return super.clone();\n'
    '    }\n'
    '}\n'
    '\n'
    'class H implements Cloneable {\n'
    '    public Object clone() { return new H(); } // TRUE ProperCloneImplementation\n'
    '}\n'
    '\n'
    'class K {\n'
    '    public boolean equals(Object o) { return o == this; } // TRUE OverrideBothEqualsAndHashcode\n'
    '}\n'
    '\n'
    'class L {\n'
    '    String name() { return "ok"; }\n'
    '    boolean same(String a) {\n'
    '        return a != null && name().equals(a); // TRUE UnusedNullCheckInEquals\n'
    '    }\n'
    '}\n'
)

_NEVER_FIRED_TEST = (
    'package p;\n'
    '\n'
    'import junit.framework.TestCase;\n'
    'import org.junit.Test;\n'
    'import org.junit.Assert;\n'
    '\n'
    'public class FTest extends TestCase {\n'
    '    public void setup() { } // TRUE JUnitSpelling\n'
    '    public static junit.framework.Test suite() { return null; }\n'
    '}\n'
    '\n'
    'class GTest {\n'
    '    public void tearDown() { } // TRUE UnitTestShouldUseAfterAnnotation\n'
    '    public void setUp() { } // TRUE UnitTestShouldUseBeforeAnnotation\n'
    '    @Test\n'
    '    public void t() { Assert.assertTrue(true); } // TRUE UnnecessaryBooleanAssertion\n'
    '}\n'
    '\n'
    'class HTest extends TestCase {\n'
    '    public junit.framework.Test suite() { return null; } // TRUE JUnitStaticSuite\n'
    '}\n'
)


def _planted(tmp_path: Path, files: dict[str, str]) -> tuple[list[tuple[str, int, str, str]], list]:
    """Runs PMD on planted files, and returns the findings and the rules that the "// TRUE" markers name."""
    target = tmp_path / "t"
    for name, text in files.items():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_text(text, encoding="utf-8")
    context = base.RunnerContext(
        target_path=target, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )
    result = pmd.PmdRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner()).run(context)
    assert result.status is base.RunnerStatus.RAN, result.message
    found = sorted(
        (
            item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            item["locations"][0]["physicalLocation"]["region"]["startLine"],
            item["ruleId"].split(".")[-1],
            item["level"],
        )
        for item in result.sarif["runs"][0]["results"]
    )
    wanted = sorted(
        (name, number, rule)
        for name, text in files.items()
        for number, line in enumerate(text.splitlines(), 1)
        if "// TRUE " in line
        for rule in line.split("// TRUE ")[1].split()
    )
    return found, wanted


def test_each_default_rule_that_never_fired_on_public_code_fires_on_a_planted_case(tmp_path: Path) -> None:
    found, wanted = _planted(
        tmp_path, {"src/main/java/p/F.java": _NEVER_FIRED_MAIN, "src/test/java/p/FTest.java": _NEVER_FIRED_TEST}
    )
    assert [(name, number, rule) for name, number, rule, _level in found] == wanted
    assert len({rule for _, _, rule in wanted}) == 26


def test_each_error_rule_fires_on_its_defect_and_not_on_a_near_miss(tmp_path: Path) -> None:
    found, wanted = _planted(tmp_path, {"src/main/java/p/E.java": _ERROR_CASES})
    warned = [
        ("src/main/java/p/E.java", number, line.split("// WARNING ")[1].strip())
        for number, line in enumerate(_ERROR_CASES.splitlines(), 1)
        if "// WARNING " in line
    ]
    assert found == sorted(
        [(name, number, rule, "error") for name, number, rule in wanted]
        + [(name, number, rule, "warning") for name, number, rule in warned]
    )
    assert {rule for _, _, rule in wanted} == set(pmd.ERROR_RULES)


def test_a_clean_target_runs_with_no_finding(tmp_path: Path) -> None:
    found, wanted = _planted(tmp_path, {"src/main/java/p/C.java": "package p;\n\nclass C {\n}\n"})
    assert found == [] and wanted == []


# Small stand-ins for the Keycloak and JAX-RS types, with the same names and the same AutoCloseable parents. javac in
# the PMD image, which is the pinned Temurin JDK, compiles them. So PMD resolves the types from a classpath, as it does
# after a real build.
_STUBS = {
    "org/keycloak/models/KeycloakSession.java": (
        "package org.keycloak.models;\npublic interface KeycloakSession extends AutoCloseable { void close(); }\n"
    ),
    "org/keycloak/models/KeycloakSessionFactory.java": (
        "package org.keycloak.models;\npublic interface KeycloakSessionFactory { KeycloakSession create(); }\n"
    ),
    "org/keycloak/authentication/AbstractAuthenticationFlowContext.java": (
        "package org.keycloak.authentication;\n"
        "public interface AbstractAuthenticationFlowContext { org.keycloak.models.KeycloakSession getSession(); }\n"
    ),
    "org/keycloak/authentication/AuthenticationFlowContext.java": (
        "package org.keycloak.authentication;\n"
        "public interface AuthenticationFlowContext extends AbstractAuthenticationFlowContext {\n"
        "    org.keycloak.forms.login.LoginFormsProvider form();\n"
        "    void challenge(jakarta.ws.rs.core.Response response);\n"
        "}\n"
    ),
    "org/keycloak/forms/login/LoginFormsProvider.java": (
        "package org.keycloak.forms.login;\n"
        "public interface LoginFormsProvider { jakarta.ws.rs.core.Response createForm(String template); }\n"
    ),
    "org/keycloak/provider/ProviderEvent.java": (
        "package org.keycloak.provider;\n"
        "public interface ProviderEvent {\n"
        "    default org.keycloak.models.KeycloakSession getKeycloakSession() { return null; }\n"
        "}\n"
    ),
    "org/keycloak/models/RealmPostCreateEvent.java": (
        "package org.keycloak.models;\n"
        "public interface RealmPostCreateEvent extends org.keycloak.provider.ProviderEvent { }\n"
    ),
    "jakarta/ws/rs/core/Response.java": (
        "package jakarta.ws.rs.core;\n"
        "public abstract class Response implements AutoCloseable {\n"
        "    public abstract void close();\n"
        "    public static ResponseBuilder ok() { return null; }\n"
        "    public abstract static class ResponseBuilder { public abstract Response build(); }\n"
        "}\n"
    ),
    "jakarta/ws/rs/client/Client.java": (
        "package jakarta.ws.rs.client;\npublic interface Client extends AutoCloseable { void close(); }\n"
    ),
    "jakarta/ws/rs/client/ClientBuilder.java": (
        "package jakarta.ws.rs.client;\n"
        "public class ClientBuilder { public static Client newClient() { return null; } }\n"
    ),
}

# The objects that a framework owns are not reported, nor is a thread pool that the code shuts down in a finally
# block. A session that the code creates, a JAX-RS client, and a thread pool are AutoCloseable resources that the code
# must close, so each "// TRUE" line is reported.
_OWNED_CASES = (
    "package p;\n"
    "\n"
    "import jakarta.ws.rs.client.Client;\n"
    "import jakarta.ws.rs.client.ClientBuilder;\n"
    "import jakarta.ws.rs.core.Response;\n"
    "import java.io.FileInputStream;\n"
    "import java.io.IOException;\n"
    "import java.io.StringWriter;\n"
    "import java.util.List;\n"
    "import java.util.concurrent.ExecutorService;\n"
    "import java.util.concurrent.Executors;\n"
    "import java.util.concurrent.LinkedBlockingQueue;\n"
    "import java.util.concurrent.ThreadPoolExecutor;\n"
    "import java.util.concurrent.TimeUnit;\n"
    "import java.util.stream.Stream;\n"
    "import org.keycloak.authentication.AuthenticationFlowContext;\n"
    "import org.keycloak.models.KeycloakSession;\n"
    "import org.keycloak.models.KeycloakSessionFactory;\n"
    "import org.keycloak.models.RealmPostCreateEvent;\n"
    "\n"
    "class R {\n"
    "    String owned(AuthenticationFlowContext context) {\n"
    "        KeycloakSession session = context.getSession();\n"
    "        return session.toString();\n"
    "    }\n"
    "    String event(RealmPostCreateEvent event) {\n"
    "        KeycloakSession session = event.getKeycloakSession();\n"
    "        return session.toString();\n"
    "    }\n"
    "    void page(AuthenticationFlowContext context) {\n"
    "        Response page = context.form().createForm(\"login.ftl\");\n"
    "        context.challenge(page);\n"
    "    }\n"
    "    void built(AuthenticationFlowContext context) {\n"
    "        Response response = Response.ok().build();\n"
    "        context.challenge(response);\n"
    "    }\n"
    "    String created(KeycloakSessionFactory factory) {\n"
    "        KeycloakSession session = factory.create(); // TRUE CloseResource\n"
    "        return session.toString();\n"
    "    }\n"
    "    String client() {\n"
    "        Client client = ClientBuilder.newClient(); // TRUE CloseResource\n"
    "        return client.toString();\n"
    "    }\n"
    "    String pool() {\n"
    "        ExecutorService pool = Executors.newFixedThreadPool(2); // TRUE CloseResource\n"
    "        return pool.toString();\n"
    "    }\n"
    "    void shutDown() {\n"
    "        ExecutorService pool = Executors.newFixedThreadPool(2);\n"
    "        try { pool.submit(() -> 1); } finally { pool.shutdown(); }\n"
    "    }\n"
    "    void typedPool() {\n"
    "        ThreadPoolExecutor pool =\n"
    "            new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, new LinkedBlockingQueue<>());\n"
    "        try { pool.submit(() -> 1); } finally { pool.shutdownNow(); }\n"
    "    }\n"
    # PMD places a reassignment's violation on the assignment, where both checks report it. It shows once.
    "    void reassigned() {\n"
    "        ExecutorService pool = Executors.newFixedThreadPool(2);\n"
    "        pool = Executors.newFixedThreadPool(3); // TRUE CloseResource\n"
    "        try { pool.submit(() -> 1); } finally { pool.close(); }\n"
    "    }\n"
    # The four cases of review row 0003.1, and the shutdownNow() case (#509). A shutdown() that only sets a flag
    # does not close the stream that the handle owns.
    "    void handleShutdown() throws IOException {\n"
    "        Handle handle = new Handle(\"a\"); // TRUE CloseResource\n"
    "        try { handle.use(); } finally { handle.shutdown(); }\n"
    "    }\n"
    "    void handleShutdownNow() throws IOException {\n"
    "        Handle handle = new Handle(\"a\"); // TRUE CloseResource\n"
    "        try { handle.use(); } finally { handle.shutdownNow(); }\n"
    "    }\n"
    "    void handleNeither() throws IOException {\n"
    "        Handle handle = new Handle(\"a\"); // TRUE CloseResource\n"
    "        handle.use();\n"
    "    }\n"
    "    void handleClosed() throws IOException {\n"
    "        Handle handle = new Handle(\"a\");\n"
    "        try { handle.use(); } finally { handle.close(); }\n"
    "    }\n"
    # PMD's own allowed types hold no resource, and ForePass keeps them when it sets the property.
    "    String writer() {\n"
    "        StringWriter out = new StringWriter();\n"
    "        out.write(\"x\");\n"
    "        return out.toString();\n"
    "    }\n"
    "    long stream(List<String> items) {\n"
    "        Stream<String> values = items.stream();\n"
    "        return values.count();\n"
    "    }\n"
    # A subclass of a pool is a pool too: its shutdown counts, and a leak of it is reported once.
    "    void subclass() {\n"
    "        OwnPool pool = new OwnPool();\n"
    "        try { pool.submit(() -> 1); } finally { pool.shutdown(); }\n"
    "    }\n"
    "    String subclassLeak() {\n"
    "        OwnPool pool = new OwnPool(); // TRUE CloseResource\n"
    "        return pool.toString();\n"
    "    }\n"
    # The annotation that names CloseResource hides a thread pool finding of the second check too.
    "    @SuppressWarnings(\"PMD.CloseResource\")\n"
    "    String annotated() {\n"
    "        ExecutorService pool = Executors.newFixedThreadPool(2); // HIDDEN CloseResource\n"
    "        return pool.toString();\n"
    "    }\n"
    # Both checks see a subclass, and PMD hides it in each, so the mode never reports it once.
    "    @SuppressWarnings(\"PMD.CloseResource\")\n"
    "    String annotatedSubclass() {\n"
    "        OwnPool pool = new OwnPool(); // HIDDEN CloseResource\n"
    "        return pool.toString();\n"
    "    }\n"
    # An annotation hides a subclass in the first check, which does not count its shutdown. The second check counts
    # it, so no mode reports it.
    "    @SuppressWarnings(\"PMD.CloseResource\")\n"
    "    void annotatedShutDown() {\n"
    "        OwnPool pool = new OwnPool();\n"
    "        try { pool.submit(() -> 1); } finally { pool.shutdown(); }\n"
    "    }\n"
    "}\n"
    "\n"
    "class OwnPool extends ThreadPoolExecutor {\n"
    "    OwnPool() { super(1, 1, 0, TimeUnit.SECONDS, new LinkedBlockingQueue<>()); }\n"
    "}\n"
    "\n"
    "class Handle implements AutoCloseable {\n"
    "    private final FileInputStream in;\n"
    "    private boolean open = true;\n"
    "    Handle(String path) throws IOException { in = new FileInputStream(path); }\n"
    "    void use() { open = open && true; }\n"
    "    void shutdown() { open = false; }\n"
    "    void shutdownNow() { open = false; }\n"
    "    @Override public void close() throws IOException { in.close(); }\n"
    "}\n"
)


class _StubBuild:
    """Stands in for the Java build stage, with the compiled stubs as the one module's classes."""

    def __init__(self, workdir: Path) -> None:
        classes = workdir / "src" / "target" / "classes"
        module = java_build.JavaModule(folder="", classes=classes, classpath=(classes,))
        self.build = java_build.JavaBuild(
            path="forepass", status=base.RunnerStatus.RAN, message="built", modules=(module,), workdir=workdir
        )

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self.build


def test_close_resource_skips_objects_that_a_framework_owns_and_reports_the_others(tmp_path: Path) -> None:
    stubs = tmp_path / "stubs"
    for name, text in _STUBS.items():
        (stubs / name).parent.mkdir(parents=True, exist_ok=True)
        (stubs / name).write_text(text, encoding="utf-8")
    workdir = tmp_path / "copy" / "scratch" / "java-build"
    classes = workdir / "src" / "target" / "classes"
    classes.mkdir(parents=True)
    subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp",
         "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{stubs}:/stubs:ro", "-v", f"{classes}:/out",
         "--entrypoint", "javac", _LOCK.get("pmd").source, "-d", "/out",
         *(f"/stubs/{name}" for name in _STUBS)],
        capture_output=True, text=True, check=True,
    )
    target = tmp_path / "t"
    (target / "src/main/java/p").mkdir(parents=True)
    (target / "src/main/java/p/R.java").write_text(_OWNED_CASES, encoding="utf-8")
    context = base.RunnerContext(
        target_path=target, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )
    runner = pmd.PmdRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner(), build=_StubBuild(workdir))
    result = runner.run(context)
    assert result.status is base.RunnerStatus.RAN and "classpath of 1 built module(s)" in result.message
    found = sorted(
        item["locations"][0]["physicalLocation"]["region"]["startLine"]
        for item in result.sarif["runs"][0]["results"]
        if item["ruleId"] == "pmd.errorprone.CloseResource"
    )
    wanted = [number for number, line in enumerate(_OWNED_CASES.splitlines(), 1) if "// TRUE CloseResource" in line]
    assert found == wanted
    # The mode never reports the hidden pool, with the form that hid it.
    strict = base.RunnerContext(
        target_path=target, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-2"),
        inline_suppressions="never",
    )
    results = [
        item
        for item in runner.run(strict).sarif["runs"][0]["results"]
        if item["ruleId"] == "pmd.errorprone.CloseResource"
    ]
    hidden = [number for number, line in enumerate(_OWNED_CASES.splitlines(), 1) if "// HIDDEN CloseResource" in line]
    assert sorted(item["locations"][0]["physicalLocation"]["region"]["startLine"] for item in results) == sorted(
        wanted + hidden
    )
    assert all(
        "a @SuppressWarnings annotation" in item["message"]["text"]
        for item in results
        if item["locations"][0]["physicalLocation"]["region"]["startLine"] in hidden
    )
