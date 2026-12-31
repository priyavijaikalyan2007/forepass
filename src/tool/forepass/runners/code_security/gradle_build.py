# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 42e2fe76-7075-435d-9079-d7521c1da875
# Created: 2026

# COMPONENT: ForePassGradleBuild
# PURPOSE: Runs ForePass's own Gradle build of a target, for the tools that read class files and dependencies.
# RELATES: [[ForePassJavaBuild]] [[ForePassContainer]] [[ForePassConfiguration]]
# FLOW: JavaBuildStage -> GradleBuild.build -> Gradle download and check -> resolve with the network -> offline
#       compile -> export -> modules
# SECURITY: The target stays unchanged. Gradle runs the target's settings and build scripts, which are code, so each
#           step runs on a copy, in a hardened container, as a user that is not root. Only the resolve step has the
#           network, and only with the grant `gradle = "resolve"`. The target's wrapper never runs. ForePass downloads
#           the Gradle release that the wrapper names from services.gradle.org, in a container without the copy, and
#           checks Gradle's SHA-256 and its PGP signature on each run. No container gets the user's Gradle folder,
#           the user's Maven repository, or the Docker engine's socket.

"""ForePass's own Gradle build, task #467, part of decision D42.

The user chose on 24 December 2026 that the build uses the exact Gradle release
that the target's wrapper names. The wrapper script and its jar never run.
ForePass reads the version from `gradle/wrapper/gradle-wrapper.properties` and
downloads that release from services.gradle.org. Gradle signs each release, so
ForePass checks the signature against Gradle's keys, which the Java build image
holds, and Gradle's SHA-256.

The image holds JDK 17, JDK 21, and JDK 25, as the user chose on 24 and
27 December 2026 (#476, #484). Each Java toolchain that a project asks for
compiles on the oldest of them that covers it, for the release that it asks
for. Only Gradle uses JDK 17, since the other Java images hold JDK 21 and 25. Gradle compiles for
Java 25 and runs on it from 9.1.0 on, so an older Gradle uses JDK 21 only.
Gradle itself runs on JDK 21, or on JDK 25 when the build's daemon JVM file
asks for a JDK newer than 21. A project that asks for a newer Java than the
build can use does not compile, and the build names it.

The copy has no `.git` folder, since git history can hold anything. The user
chose that a Gradle build gets a new repository of one commit, which holds the
files of the copy, so a task that calls git runs (#475). Its revision is not
the target's.

Each Gradle build of the target runs in two steps, on a copy:

1. The resolve step, with the network. Gradle configures the build, which runs
   its settings and build scripts and downloads its plugins. An init script of
   ForePass then resolves each configuration of each project.
2. The build step, with no network and Gradle's `--offline` flag. Gradle
   compiles the main classes, and the test classes for a build with tests. An
   init script records each javac call, marks each compile that finished, and
   writes each Java project's source folders, class folders, classpaths, and
   dependencies.

The init scripts run inside the target's build, so ForePass reads what they
write as untrusted input. Each path must sit under the work folder.
"""

import os
import re
import shutil
import time
import zipfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import container, process, prose
from forepass.core.configuration import Configuration
from forepass.core.output_layout import OutputLayout
from forepass.runners import base, exclusions
from forepass.runners.code_security import java_build

NETWORK_GRANT = "gradle"
# The folder of the output folder that keeps each downloaded Gradle release, so a later run downloads none.
DISTRIBUTIONS_FOLDER = "gradle-dists"
DISTRIBUTIONS = "https://services.gradle.org/distributions"
# Gradle runs on Java 21 from 8.5 on, per Gradle's compatibility matrix.
MINIMUM_VERSION = (8, 5)
SETTINGS_FILES = ("settings.gradle.kts", "settings.gradle")
BUILD_FILES = ("build.gradle.kts", "build.gradle")
WRAPPER_PROPERTIES = "gradle/wrapper/gradle-wrapper.properties"
# Gradle 8.9 and later read the JDK that runs the build from this file, and can download it when it is missing.
DAEMON_JVM_PROPERTIES = "gradle/gradle-daemon-jvm.properties"
# Gradle 8.8 read the same criteria from this name, per its user guide.
DAEMON_JVM_FILES = (DAEMON_JVM_PROPERTIES, "gradle/daemon-jvm.properties")
# Gradle's release keys, from gradle.org/keys: each primary key's fingerprint, and the time when Gradle revoked it.
# Gradle superseded the previous key on 8 August 2026. Its signatures from before then stay valid.
SIGNING_KEYS: Mapping[str, int | None] = {
    "EA96F38569C044AAEF7FCF732887F479B0B9771A": None,
    "1BD97A6A154E7810EE0BC832E2F38302C8075E3D": 1786190400,
}
# The Gradle keys that the Java build image holds, from containers/java-build/gradle-release-keys.asc.
IMAGE_KEYS = "/opt/forepass/gradle/release-keys.asc"
VERSION = re.compile(r"\d+\.\d+(?:\.\d+)?")
# The Maven parameters of pitest-maven that the PIT runner reads, by the name of the Gradle plugin's property.
PITEST_PROPERTIES = {
    "targetClasses": "targetClasses",
    "targetTests": "targetTests",
    "excludedClasses": "excludedClasses",
    "excludedMethods": "excludedMethods",
    "excludedTestClasses": "excludedTestClasses",
    "avoidCallsTo": "avoidCallsTo",
    "mutators": "mutators",
    "features": "features",
    "timeoutFactor": "timeoutFactor",
    "timeoutConstInMillis": "timeoutConstant",
    "jvmArgs": "jvmArgs",
    "excludedGroups": "excludedGroups",
    "includedGroups": "includedGroups",
    "includedTestMethods": "includedTestMethods",
    "maxSurviving": "maxSurviving",
}

_DISTRIBUTION_URL = re.compile(r"/gradle-(?P<version>[^/]+?)-(?P<kind>bin|all)\.zip$")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_HOME = "/opt/forepass-gradle"
_WORK = "/work"
_SRC = "/work/src"
# The JDK that Gradle runs on, unless the build's daemon JVM file asks for a newer one.
_JDK = 21
# Gradle compiles for Java 25 and runs on it from 9.1.0 on, per Gradle's compatibility matrix.
JDK25_VERSION = (9, 1)
# The JDKs of ForePass's build image. Beside the JDKs of each Java image, it holds JDK 17 (#484), so that a Gradle
# toolchain that asks for Java 17 or older gets JDK 17. javac compiles for an older release on a newer JDK, and a
# Groovy compiler reads the classes of the JDK that it runs on, so old Groovy cannot compile on JDK 21.
BUILD_JDK_HOMES: Mapping[int, str] = {17: "/opt/java/jdk17", **java_build.JDK_HOMES}
_TOOLCHAIN_VERSION = re.compile(r"^\s*toolchainVersion\s*[=:]\s*(\d+)\s*$", re.MULTILINE)
_DOWNLOAD_TIMEOUT = 1800.0
_VERIFY_TIMEOUT = 600.0
_STEP_TIMEOUT = 3600.0
_MAX_REASON = 400
_SKIP_DIRS = frozenset(exclusions.DEFAULT_EXCLUDE_DIRS) | {".forepass"}
# The classpaths that a module's classpath joins, in order: those of the main and the test source sets.
_CLASSPATHS = (("main", "compile"), ("main", "runtime"), ("test", "compile"), ("test", "runtime"))
_FAILED_TASK = re.compile(r"Execution failed for task '(?P<task>[^']+)'")
_UNKNOWN_CAUSE = "Gradle gave a cause that ForePass does not know. Run the build yourself to see it."
# A Gradle task or project path, such as :api:compileJava, which a report may name.
_GRADLE_PATH = re.compile(r":?[A-Za-z0-9_.-]+(?::[A-Za-z0-9_.-]+)*|:")
# Gradle's own words for why a build stopped, each with the fixed text that a report gives (#513). A log line can
# quote the target, so no report repeats one. The more specific words come first, since the first that a reason holds
# names it.
_GRADLE_CAUSES = (
    ("] was not found", "Gradle did not find a plugin that the build names."),
    ("error: release version", "The JDK does not support the Java release that the build asks for."),
    ("Compilation failed", "It did not compile."),
    ("Compiler initialization failed", "The Java compiler did not start."),
    ("Cannot find a Java installation matching", "The image holds no JDK that the build asks for."),
    ("A problem occurred starting process", "A process that the build starts did not start."),
    ("Could not resolve all", "Gradle could not resolve its dependencies."),
    ("Could not resolve", "Gradle could not resolve a dependency."),
    ("Could not find", "Gradle could not find an artifact or a method that the build names."),
    ("Could not GET", "Gradle could not download an artifact."),
    ("Could not download", "Gradle could not download an artifact."),
    ("A problem occurred evaluating", "Gradle could not evaluate a build script."),
    ("A problem occurred configuring", "Gradle could not configure a project."),
    ("Could not compile build file", "Gradle could not compile a build script."),
    ("Could not compile settings file", "Gradle could not compile the settings script."),
    ("not found in root project", "Gradle did not find a task that the command names."),
    ("Unsupported class file major version", "Gradle does not support the JDK of the build."),
    ("There were failing tests", "Its tests failed."),
    ("Execution failed for task", "A Gradle task failed."),
)
# A compile task of the Groovy, Scala, or Kotlin plugin, such as :app:compileTestGroovy.
_OTHER_COMPILE = re.compile(r":compile\w*(Groovy|Scala|Kotlin)$")
_JAVA_PATH = re.compile(r"[A-Za-z0-9_$-]+(?:/[A-Za-z0-9_.$-]+)*\.java")
_COMPILER_ERROR = re.compile(r"^\s*(?P<file>/work/src/\S+?\.java):(?P<line>\d+): error: (?P<message>.*)$")
_DAY = 86400

# The flags of each Gradle call. The build runs once, so no daemon outlives it. No build scan, build cache, or
# file watcher runs, and Gradle downloads no JDK. ForePass's init scripts read across projects, which Isolated
# Projects forbids, and Isolated Projects needs the configuration cache. So both are off, by the property's names in
# Gradle 9 and in Gradle 8. A flag of the command line wins over the project's gradle.properties.
_FLAGS = (
    "--no-daemon --no-scan --no-build-cache --no-configuration-cache --no-watch-fs --console=plain"
    f" -g {_WORK}/gh -Dorg.gradle.java.installations.auto-download=false"
    " -Dorg.gradle.java.installations.auto-detect=false"
    " -Dorg.gradle.isolated-projects=false -Dorg.gradle.unsafe.isolated-projects=false"
    f" -I {_HOME}/init/forepass-toolchain.gradle"
)

# The git settings of each Gradle step: no system or user file, and the copy counts as safe though the host user
# owns it. The one commit has a fixed author and date, so its revision is the same for the same files.
_GIT_ENV = {
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_COUNT": "1",
    "GIT_CONFIG_KEY_0": "safe.directory",
    "GIT_CONFIG_VALUE_0": "*",
    "GIT_AUTHOR_NAME": "ForePass",
    "GIT_AUTHOR_EMAIL": "forepass@invalid",
    "GIT_AUTHOR_DATE": "2000-01-01T00:00:00+0000",
    "GIT_COMMITTER_NAME": "ForePass",
    "GIT_COMMITTER_EMAIL": "forepass@invalid",
    "GIT_COMMITTER_DATE": "2000-01-01T00:00:00+0000",
}
# Makes the copy a new repository with one commit of its files, which git's ignore rules of the copy choose.
_REPOSITORY_SCRIPT = (
    f"set -eu; cd {_SRC}; git init -q -b main .; git add -A; "
    "git commit -q --no-gpg-sign --no-verify -m \"ForePass's copy of the target\""
)

# Downloads a Gradle release and its checksum and signature into a staging folder of the cache, then moves it in.
_DOWNLOAD_SCRIPT = (
    'set -eu; version="$1"; file="gradle-${version}-bin.zip"; staging=$(mktemp -d "/dists/.download-XXXXXX"); '
    'for name in "${file}" "${file}.sha256" "${file}.asc"; do '
    "curl -fsSL --proto '=https' --tlsv1.2 --retry 2 -o \"${staging}/${name}\" "
    f'"{DISTRIBUTIONS}/${{name}}"; done; '
    'rm -rf "/dists/${version}"; mv "${staging}" "/dists/${version}"'
)

# Prints the published and the actual SHA-256 of a release in the cache, then gpg's status lines for its signature.
_VERIFY_SCRIPT = (
    'set -u; version="$1"; file="gradle-${version}-bin.zip"; cd "/dists/${version}" || exit 3; '
    "expected=$(tr -d ' \\r\\n' < \"${file}.sha256\"); actual=$(sha256sum \"${file}\" | cut -d ' ' -f 1); "
    'echo "@@sha256 ${expected} ${actual}"; export GNUPGHOME=$(mktemp -d); '
    f"gpg --batch --quiet --import {IMAGE_KEYS} >/dev/null 2>&1; "
    'gpg --batch --status-fd 1 --verify "${file}.asc" "${file}" 2>/dev/null; true'
)

# Compiles each project on the image's JDK, for the Java release that its toolchain asks for.
TOOLCHAIN_SCRIPT = """\
// ForePass: each toolchain request compiles on the oldest JDK of the image that covers it, for the requested release.
// FOREPASS_JDKS lists the JDKs that this Gradle release can use, oldest first.
def forepassJdks = (System.getenv('FOREPASS_JDKS') ?: '21').tokenize(' ').collect { it as int }
def forepassJdkFor = { int number -> forepassJdks.find { it >= number } }
allprojects { p ->
  p.afterEvaluate {
    def java = p.extensions.findByName('java')
    if (java == null) return
    def requested = java.toolchain.languageVersion.getOrNull()
    if (requested == null) return
    def number = requested.asInt()
    p.ext.forepassRequested = number
    java.toolchain.languageVersion.set(JavaLanguageVersion.of(forepassJdkFor(number) ?: forepassJdks.max()))
    java.toolchain.vendor.set((JvmVendorSpec) null)
    java.toolchain.implementation.set((JvmImplementation) null)
    p.tasks.withType(JavaCompile).configureEach { t ->
      if (!t.options.release.isPresent()) t.options.release.set(number)
    }
  }
}

// A compile task can name its own compiler, such as for a multi-release jar. A request up to the newest JDK compiles
// on the oldest JDK that covers it, for the requested release. A newer request whose task sets a release that the
// newest JDK covers compiles on the newest JDK, for that release, and is recorded. Any other newer request cannot
// compile, so the task is skipped and recorded. A JavaExec task, such as a code generator, that asks for a newer JVM
// runs on the newest JDK, and is recorded.
def forepassAsked = { Exception e ->
  def text = ''
  for (def cause = e; cause != null; cause = cause.cause) text += ' ' + (cause.message ?: '')
  def match = text =~ /languageVersion=(\\d+)/
  return match.find() ? (match.group(1) as int) : -1
}
def forepassRecord = { String kind, String line ->
  def meta = System.getenv('FOREPASS_GRADLE_META')
  if (!meta) return
  def folder = new File(meta, kind); folder.mkdirs()
  File.createTempFile('task', '.txt', folder).text = line + '\\n'
}
gradle.taskGraph.whenReady { graph ->
  graph.allTasks.findAll { it instanceof JavaCompile }.each { t ->
    try {
      t.javaCompiler.get()
    } catch (Exception e) {
      def number = forepassAsked(e)
      def jdk = number > 0 ? forepassJdkFor(number) : null
      def release = t.options.release.getOrNull()
      def newer = jdk == null && number > 0 && release != null && forepassJdkFor(release as int) != null
      if (newer) jdk = forepassJdks.max()
      if (jdk != null) {
        def service = t.project.extensions.getByType(JavaToolchainService)
        def chosen = jdk
        t.javaCompiler.set(service.compilerFor { languageVersion.set(JavaLanguageVersion.of(chosen)) })
        if (!t.options.release.isPresent()) t.options.release.set(number)
        if (newer) forepassRecord('newer', "${t.path}\\t${number}\\t${chosen}")
      } else {
        t.enabled = false
        forepassRecord('skipped', "${t.path}\\t${number > 0 ? number : ''}")
      }
    }
  }
  graph.allTasks.findAll { it instanceof JavaExec }.each { t ->
    try {
      t.javaLauncher.getOrNull()
    } catch (Exception e) {
      def number = forepassAsked(e)
      if (number <= forepassJdks.max()) return
      def service = t.project.extensions.getByType(JavaToolchainService)
      def chosen = forepassJdks.max()
      t.javaLauncher.set(service.launcherFor { languageVersion.set(JavaLanguageVersion.of(chosen)) })
      forepassRecord('newer', "${t.path}\\t${number}\\t${chosen}")
    }
  }
}
"""

# Resolves each configuration that can be resolved, so that the build step runs offline. The Groovy and Scala plugins
# work out the classpath of each compiler from the Groovy or Scala jar of the task's classpath, outside each project
# configuration (#480), so the script also resolves the classpath that each such task uses. Kotlin's compiler
# classpath is a configuration.
RESOLVE_SCRIPT = """\
// ForePass: resolves each resolvable configuration, and each compiler classpath of a Groovy or Scala task, so that
// the build can run offline.
allprojects { p ->
  p.tasks.register('forepassResolve') {
    doLast {
      p.configurations.findAll { it.canBeResolved }.each { c ->
        try { c.resolve() } catch (Exception e) { println "@@forepass unresolved ${p.path} ${c.name}" }
      }
      // Only the Groovy and Scala compile tasks, so that the step configures no other task of the build, which
      // could throw.
      try {
        p.tasks.withType(GroovyCompile).each { t ->
          try { t.groovyClasspath.files } catch (Exception e) { println "@@forepass unresolved ${t.path} groovy" }
        }
        p.tasks.withType(ScalaCompile).each { t ->
          try { t.scalaClasspath.files } catch (Exception e) { println "@@forepass unresolved ${t.path} scala" }
        }
      } catch (Exception e) {
        println "@@forepass unresolved ${p.path} compilers"
      }
    }
  }
}
"""

# Records each javac call and each compile that finished, and writes each Java project's outputs and classpaths.
EXPORT_SCRIPT = (
    """\
// ForePass: records each javac call and each compile that finished, and writes each Java project's folders,
// classpaths, and dependencies.
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.api.artifacts.result.ResolvedDependencyResult

def meta = new File(System.getenv('FOREPASS_GRADLE_META'))
def records = new File(System.getenv('FOREPASS_JAVAC_RECORDS'))
def quoted = { String text ->
  '"' + text.replace('\\\\', '\\\\\\\\').replace('"', '\\\\"').replace('\\n', '\\\\n') + '"'
}
def clean = { Object value -> value.toString().replace('\\t', ' ').replace('\\n', ' ') }
// A module, as Gradle tells it: a folder or jar with module-info.class, or a jar that names its module.
def isModule = { File file ->
  if (file.isDirectory()) return new File(file, 'module-info.class').isFile()
  if (!file.isFile() || !file.name.endsWith('.jar')) return false
  try {
    def jar = new java.util.jar.JarFile(file)
    try {
      if (jar.getEntry('module-info.class') != null) return true
      def attributes = jar.manifest?.mainAttributes
      if (attributes?.getValue('Automatic-Module-Name')) return true
      return attributes?.getValue('Multi-Release') == 'true' &&
        jar.entries().toList().any { it.name ==~ /META-INF\\/versions\\/\\d+\\/module-info\\.class/ }
    } finally {
      jar.close()
    }
  } catch (Exception e) {
    return false
  }
}

// Kotlin's compile task, by the name of its interface, since the init script cannot load Kotlin's plugin classes.
def isKotlinCompile = { Class type ->
  for (def c = type; c != null; c = c.superclass) {
    if (c.interfaces.any { it.name == 'org.jetbrains.kotlin.gradle.tasks.KotlinCompileTool' }) return true
  }
  return false
}

allprojects { p ->
  p.tasks.withType(JavaCompile).configureEach { t ->
    t.doFirst {
      records.mkdirs()
      def args = ['-d', t.destinationDirectory.get().asFile.path]
      def generated = t.options.generatedSourceOutputDirectory.getOrNull()
      if (generated != null) args += ['-s', generated.asFile.path]
      // Gradle puts each module of the classpath on the module path when the sources hold module-info.java.
      def files = t.classpath.files as List
      def modular = t.source.files.any { it.name == 'module-info.java' } && t.modularity.inferModulePath.getOrElse(true)
      def modules = modular ? files.findAll { isModule(it) } : []
      def classpath = (files - modules).collect { it.path }.join(':')
      if (classpath) args += ['-classpath', classpath]
      if (modules) args += ['--module-path', modules.collect { it.path }.join(':')]
      def processors = t.options.annotationProcessorPath
      def processorPath = processors == null ? '' : processors.files.collect { it.path }.join(':')
      if (processorPath) args += ['-processorpath', processorPath] else args += ['-proc:none']
      def release = t.options.release.getOrNull()
      if (release != null) args += ['--release', release.toString()]
      else args += ['-source', t.sourceCompatibility, '-target', t.targetCompatibility]
      if (t.options.encoding) args += ['-encoding', t.options.encoding]
      args += t.options.allCompilerArgs.collect { it.toString() }
      args += t.source.files.collect { it.path }.sort()
      def file = File.createTempFile('gradle', '.args', records)
      file.text = args.collect { quoted(it.toString()) }.join('\\n') + '\\n'
    }
    t.doLast {
      def done = new File(meta, 'compiled'); done.mkdirs()
      File.createTempFile('compiled', '.txt', done).text = t.destinationDirectory.get().asFile.path + '\\n'
    }
  }
  // Each other compile that writes a class folder of a source set: Groovy's and Scala's, which are AbstractCompile
  // tasks, and Kotlin's, which are KotlinCompileTool tasks (#483). A compile that ran records its folder.
  p.tasks.configureEach { t ->
    if (t instanceof JavaCompile) return
    if (!(t instanceof AbstractCompile) && !isKotlinCompile(t.class)) return
    t.doLast {
      def done = new File(meta, 'compiled'); done.mkdirs()
      File.createTempFile('compiled', '.txt', done).text = t.destinationDirectory.get().asFile.path + '\\n'
    }
  }
  p.plugins.withId('java') {
    p.tasks.register('forepassExport') {
      doLast {
        def lines = ["project\\t${p.path}\\t${p.projectDir}"]
        def sets = p.extensions.getByName('sourceSets')
        sets.each { s ->
          s.java.srcDirs.each { lines << "source\\t${s.name}\\t${it}" }
          // Each class folder of the source set, in Gradle's order, such as build/classes/groovy/test, and the source
          // folders of its other languages (#483).
          s.output.classesDirs.files.each { lines << "classes\\t${s.name}\\t${it}" }
          ['groovy', 'kotlin', 'scala'].each { language ->
            def other = s.extensions.findByName(language)
            if (other != null && other.hasProperty('srcDirs')) {
              other.srcDirs.each { lines << "other-source\\t${s.name}\\t${it}" }
            }
          }
          if (s.output.resourcesDir != null) lines << "resources\\t${s.name}\\t${s.output.resourcesDir}"
          def compile = p.tasks.findByName(s.compileJavaTaskName)
          if (compile != null) {
            lines << "compile\\t${s.name}\\t${compile.destinationDirectory.get().asFile}"
            def generated = compile.options.generatedSourceOutputDirectory.getOrNull()
            if (generated != null) lines << "generated\\t${s.name}\\t${generated.asFile}"
          }
        }
        def compileJava = p.tasks.findByName('compileJava')
        if (compileJava != null) {
          lines << "release\\t${compileJava.options.release.getOrNull() ?: ''}\\t${compileJava.targetCompatibility}"
        }
        lines << "request\\t${p.findProperty('forepassRequested') ?: ''}"
        // A sibling project's classes and resources, for the source set that its variant comes from, such as
        // testFixtures for the capability name-test-fixtures. The export reads the resolution graph and never the
        // sibling's jar, since ForePass does not package, and a jar task that the export realizes late can have no
        // file yet.
        def outputsOf = { ProjectComponentIdentifier id, capabilities ->
          def other = p.rootProject.findProject(id.projectPath)
          def otherSets = other == null ? null : other.extensions.findByName('sourceSets')
          if (otherSets == null) return []
          def name = 'main'
          def feature = capabilities.find { it.name.startsWith(other.name + '-') }
          if (feature != null && !capabilities.any { it.name == other.name }) {
            def kebab = feature.name.substring(other.name.length() + 1)
            name = kebab.replaceAll(/-([a-z0-9])/) { all, ch -> ch.toUpperCase() }
          }
          def built = otherSets.findByName(name) ?: otherSets.findByName('main')
          if (built == null) return []
          return (built.output.classesDirs.files as List) + [built.output.resourcesDir].findAll { it != null }
        }
        // The compile and runtime classpath of each source set, such as main, test, and testFixtures.
        sets.each { s ->
          def pairs = [
            ['compile', s.compileClasspathConfigurationName], ['runtime', s.runtimeClasspathConfigurationName]
          ]
          pairs.each { pair ->
            def c = p.configurations.findByName(pair[1])
            if (c == null) return
            def where = "${s.name}\\t${pair[0]}"
            try {
              def seen = new LinkedHashSet()
              c.incoming.resolutionResult.allDependencies.each { d ->
                if (d instanceof ResolvedDependencyResult && d.selected.id instanceof ProjectComponentIdentifier) {
                  outputsOf(d.selected.id, d.resolvedVariant.capabilities).each { seen << it }
                }
              }
              def external = c.incoming.artifactView { v ->
                v.componentFilter { !(it instanceof ProjectComponentIdentifier) }
              }
              external.artifacts.artifacts.each { a ->
                def id = a.id.componentIdentifier
                if (id instanceof ModuleComponentIdentifier) {
                  lines << "dep\\t${where}\\t${id.group}:${id.module}:${id.version}\\t${a.file}"
                }
                seen << a.file
              }
              seen.each { lines << "cp\\t${where}\\t${it}" }
            } catch (Exception e) {
              lines << "unresolved\\t${where}"
              def cause = e; while (cause.cause != null && cause.cause != cause) cause = cause.cause
              println "@@forepass unresolved ${p.path} ${s.name} ${pair[0]}: ${cause.message}"
            }
          }
        }
        def pitest = p.extensions.findByName('pitest')
        if (pitest != null) {
          ["""
    + ", ".join(f"'{name}'" for name in PITEST_PROPERTIES)
    + """].each { name ->
            if (!pitest.hasProperty(name)) return
            def value = pitest."$name"
            if (value instanceof org.gradle.api.provider.Provider) value = value.getOrNull()
            if (value == null) return
            def items = value instanceof Collection ? value : [value]
            lines << (["pitest", name] + items.collect { clean(it) }).join('\\t')
          }
        }
        def exports = new File(meta, 'export'); exports.mkdirs()
        File.createTempFile('project', '.txt', exports).text = lines.join('\\n') + '\\n'
      }
    }
  }
}
"""
)

INIT_SCRIPTS = {
    "forepass-toolchain.gradle": TOOLCHAIN_SCRIPT,
    "forepass-resolve.gradle": RESOLVE_SCRIPT,
    "forepass-export.gradle": EXPORT_SCRIPT,
}


@dataclass(frozen=True)
class Wanted:
    """The Gradle release that one Gradle build of the target runs with.

    Attributes:
        version: The release, such as "9.9.4", or None when ForePass cannot tell it.
        reason: Why ForePass cannot build with it, or "" when it can.
        sha256: The SHA-256 that the wrapper pins for the release, or None.
    """

    version: str | None
    reason: str = ""
    sha256: str | None = None


@dataclass
class Outcome:
    """What ForePass's Gradle build gives the Java build stage.

    Attributes:
        modules: A module for each Java project with Java source, compiled or not.
        outputs: For each module folder, the class folder of its main compile, under /work.
        listed: For each Java project folder, its dependencies, as `JavaModule.dependencies` holds them.
        artifacts: For each jar that Gradle resolved, its path under /work, and its group:artifact:version.
        read: The folder of each Gradle build whose projects the build step wrote.
        versions: The Gradle release of each build that ran, by its folder.
        unresolved: For each project folder, each classpath that Gradle could not resolve, such as "main runtime".
        notes: The sentences that the stage adds to its summary, such as each build that did not run.
        stop: A result that ends the stage, such as for an image that is not built, or None.
    """

    modules: list[java_build.JavaModule] = field(default_factory=list)
    outputs: dict[str, str] = field(default_factory=dict)
    listed: dict[str, tuple[tuple[str, str], ...]] = field(default_factory=dict)
    artifacts: dict[str, str] = field(default_factory=dict)
    read: list[str] = field(default_factory=list)
    versions: dict[str, str] = field(default_factory=dict)
    unresolved: dict[str, tuple[str, ...]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    stop: java_build.JavaBuild | None = None


@dataclass
class _Export:
    """What the export script wrote for one Java project."""

    path: str = ""
    directory: str = ""
    sources: dict[str, list[str]] = field(default_factory=dict)
    resources: dict[str, list[str]] = field(default_factory=dict)
    # Each class folder of a source set, and the source folders of its other languages, such as Groovy (#483).
    classes: dict[str, list[str]] = field(default_factory=dict)
    other_sources: dict[str, list[str]] = field(default_factory=dict)
    compile: dict[str, str] = field(default_factory=dict)
    generated: dict[str, str] = field(default_factory=dict)
    release: str = ""
    target: str = ""
    request: str = ""
    dependencies: dict[tuple[str, str], list[tuple[str, str]]] = field(default_factory=dict)
    classpath: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    unresolved: list[tuple[str, str]] = field(default_factory=list)
    pitest: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)


def roots(target: Path, scope: object) -> list[str]:
    """Returns the folder of each Gradle build of the target, "" for the root, sorted.

    A Gradle build is a top-most folder with a settings file or a build file. A build file under it is a project of
    that build, or of a build that it includes, so ForePass does not build it alone.
    """
    found: list[str] = []
    names = (*SETTINGS_FILES, *BUILD_FILES)
    for directory, subdirectories, files in os.walk(target, followlinks=False):
        relative = Path(directory).relative_to(target).as_posix()
        folder = "" if relative == "." else relative
        if any(name in files and not Path(directory, name).is_symlink() for name in names):
            found.append(folder)
            subdirectories[:] = []
            continue
        subdirectories[:] = sorted(
            name for name in subdirectories
            if name not in _SKIP_DIRS and not _excludes(scope, f"{folder}/{name}" if folder else name)
        )
    return sorted(found)


def build_files(target: Path, scope: object) -> list[str]:
    """Returns the target-relative path of each Gradle settings file and build file, sorted."""
    found: list[str] = []
    names = (*SETTINGS_FILES, *BUILD_FILES)
    for directory, subdirectories, files in os.walk(target, followlinks=False):
        relative = Path(directory).relative_to(target).as_posix()
        folder = "" if relative == "." else relative
        subdirectories[:] = sorted(
            name for name in subdirectories
            if name not in _SKIP_DIRS and not _excludes(scope, f"{folder}/{name}" if folder else name)
        )
        if any(name in files for name in BUILD_FILES):
            # Gradle writes its outputs to the build folder beside a build file, so its files are not the target's.
            subdirectories[:] = [name for name in subdirectories if name != "build"]
        for name in names:
            path = Path(directory, name)
            if name in files and path.is_file() and not path.is_symlink():
                found.append(f"{folder}/{name}" if folder else name)
    return sorted(found)


def unread_files(target: Path, scope: object, files: Sequence[str], read: Sequence[str]) -> tuple[str, ...]:
    """Returns each Gradle file of the target that sits in a Gradle build whose projects the Java build did not read.

    Args:
        target: The target root.
        scope: The paths that the run leaves out.
        files: The target's Gradle files, from `build_files`.
        read: The folder of each Gradle build that the Java build read, from `JavaBuild.gradle_read`.
    """
    unread = [folder for folder in roots(target, scope) if folder not in set(read)]
    return tuple(name for name in files if any(not folder or name.startswith(folder + "/") for folder in unread))


def _excludes(scope: object, relative: str) -> bool:
    excludes = getattr(scope, "excludes", None)
    return bool(excludes(relative)) if callable(excludes) else False


def version_tuple(version: str) -> tuple[int, ...]:
    """Returns a release's numbers, such as (8, 14, 9) for "8.14.9"."""
    return tuple(int(part) for part in version.split("."))


def wanted(build: Path, setting: str | None) -> Wanted:
    """Returns the Gradle release of a Gradle build: the setting's, or else the one that its wrapper names."""
    if setting:
        return _usable(setting, None, "The setting java_build_gradle_version names")
    path = build / WRAPPER_PROPERTIES
    if not path.is_file() or path.is_symlink():
        return Wanted(
            None,
            f"It has no {WRAPPER_PROPERTIES}, so no file names its Gradle release. The setting"
            " java_build_gradle_version names one.",
        )
    try:
        properties = java_properties(path.read_text(encoding="utf-8", errors="replace")[:65536])
    except OSError:
        properties = {}
    url = properties.get("distributionUrl", "")
    match = _DISTRIBUTION_URL.search(url)
    if match is None:
        return Wanted(
            None,
            # The URL can hold a user name and a password, so the message does not repeat it (#513).
            "The distributionUrl of its wrapper names no Gradle release that ForePass can read. The setting"
            " java_build_gradle_version names one.",
        )
    pinned = properties.get("distributionSha256Sum", "").strip().lower()
    sha256 = pinned if match["kind"] == "bin" and _SHA256.fullmatch(pinned) else None
    return _usable(match["version"], sha256, "Its wrapper names")


def _usable(version: str, sha256: str | None, source: str) -> Wanted:
    shown = version[:40]
    if not VERSION.fullmatch(version):
        return Wanted(
            None,
            f"{source} Gradle {shown}, which is not a final release. ForePass downloads final releases only. The"
            " setting java_build_gradle_version names one.",
        )
    if version_tuple(version) < MINIMUM_VERSION:
        return Wanted(
            None,
            f"{source} Gradle {shown}, which cannot run on Java 21. Gradle runs on Java 21 from 8.5 on. The"
            " setting java_build_gradle_version names a newer release.",
        )
    return Wanted(version, sha256=sha256)


def java_properties(text: str) -> dict[str, str]:
    """Returns the pairs of a Java properties file, with its escapes read, such as `https\\://` as `https://`."""
    found: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#!":
            continue
        match = re.match(r"((?:\\.|[^=:\s\\])+)\s*[=:\s]\s*(.*)$", line)
        if match is None:
            continue
        key, value = (re.sub(r"\\(.)", r"\1", part) for part in match.groups())
        found.setdefault(key, value)
    return found


def signature_problem(stdout: str, version: str, sha256: str | None, *, now: float, min_age_days: int) -> str:
    """Returns why a downloaded release fails ForePass's checks, or "" when it passes them.

    The SHA-256 must match the one that services.gradle.org publishes, and the one that the wrapper pins. The PGP
    signature must come from one of Gradle's release keys. A signature of the previous key must predate its
    revocation. The signature's date must meet the seven-day rule.
    """
    sums = next((line.split()[1:] for line in stdout.splitlines() if line.startswith("@@sha256 ")), [])
    if len(sums) != 2 or not _SHA256.fullmatch(sums[0].lower()) or sums[0].lower() != sums[1].lower():
        return f"Gradle {version} does not match the SHA-256 that services.gradle.org publishes."
    if sha256 is not None and sha256 != sums[1].lower():
        return f"Gradle {version} does not match the distributionSha256Sum that the wrapper pins."
    statuses = [line.split() for line in stdout.splitlines() if line.startswith("[GNUPG:] ")]
    kinds = {status[1] for status in statuses if len(status) > 1}
    valid = [status for status in statuses if len(status) >= 12 and status[1] == "VALIDSIG"]
    if kinds & {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "NO_PUBKEY"} or len(valid) != 1:
        return f"Gradle {version} has no valid PGP signature from Gradle's release keys."
    primary = valid[0][11].upper()
    try:
        signed = int(valid[0][4])
    except ValueError:
        return f"Gradle {version} has no valid PGP signature from Gradle's release keys."
    if primary not in SIGNING_KEYS:
        return f"Gradle {version} is signed by a key that is not one of Gradle's release keys."
    revoked = SIGNING_KEYS[primary]
    if revoked is not None and signed >= revoked:
        return f"Gradle {version} is signed by Gradle's previous key after Gradle revoked it."
    if "REVKEYSIG" in kinds and revoked is None:
        return f"Gradle {version} is signed by a revoked key."
    age = int((now - signed) // _DAY)
    if now - signed < min_age_days * _DAY:
        return (
            f"Gradle {version} was signed {max(age, 0)} day(s) ago, and the seven-day rule asks for {min_age_days}."
        )
    return ""


def extract(archive: Path, destination: Path, version: str) -> bool:
    """Extracts a checked release into a folder, and returns whether each entry sat under its own top folder."""
    prefix = f"gradle-{version}/"
    try:
        with zipfile.ZipFile(archive) as opened:
            members = opened.infolist()
            for member in members:
                parts = Path(member.filename).parts
                if not member.filename.startswith(prefix) or member.filename.startswith("/") or ".." in parts:
                    return False
            opened.extractall(destination)
    except (OSError, zipfile.BadZipFile):
        return False
    return True


class GradleBuild:
    """Runs ForePass's own Gradle build of each Gradle build of the target, on the copy of the Java build stage."""

    def __init__(
        self,
        config: Configuration,
        command_runner: process.CommandRunner,
        layout: OutputLayout,
        image: str,
        workdir: Path,
        *,
        tests: bool = False,
        now: float | None = None,
    ) -> None:
        self._config = config
        self._runner = command_runner
        self._layout = layout
        self._image = image
        self._workdir = workdir
        self._tests = tests
        self._now = now
        # Gradle and the init scripts sit beside the work folder, so the target's build cannot change them.
        self.home = workdir.parent / f"{workdir.name}-gradle"
        self._ready: dict[str, str] = {}
        self._repository_done = False
        self._jdks: tuple[int, ...] = (_JDK,)
        self._runtime = _JDK

    def build(self, folders: Sequence[str]) -> Outcome:
        """Builds each Gradle build of the copy, and returns its modules."""
        outcome = Outcome()
        shutil.rmtree(self.home, ignore_errors=True)
        (self.home / "init").mkdir(parents=True)
        for name, text in INIT_SCRIPTS.items():
            (self.home / "init" / name).write_text(text, encoding="utf-8")
        setting = self._config.java_build_gradle_version()
        # The daemon JVM files leave each copy before the repository's one commit, so its tree is clean.
        daemons: dict[str, list[tuple[str, int | None]]] = {}
        for folder in folders:
            copy = self._workdir / "src" / folder if folder else self._workdir / "src"
            for name in DAEMON_JVM_FILES:
                daemon = copy / name
                if daemon.is_file() or daemon.is_symlink():
                    daemons.setdefault(folder, []).append((name, daemon_jdk(daemon)))
                    daemon.unlink()
        for index, folder in enumerate(folders):
            copy = self._workdir / "src" / folder if folder else self._workdir / "src"
            shown = f"/{folder}"
            want = wanted(copy, setting)
            if want.version is None:
                outcome.notes.append(f"The Gradle build in {shown} did not run. {want.reason}")
                continue
            problem = self._distribution(want)
            if outcome.stop is None and problem == _MISSING_IMAGE:
                outcome.stop = self._missing()
                return outcome
            if problem:
                outcome.notes.append(f"The Gradle build in {shown} did not run. {problem}")
                continue
            if not self._repository(outcome):
                return outcome
            jdks = usable_jdks(want.version)
            runtime = _JDK
            for name, asked in daemons.get(folder, []):
                runtime = gradle_jdk(asked, jdks)
                outcome.notes.append(
                    f"The Gradle build in {shown} ran on JDK {runtime}, and its {name}, which names"
                    + (f" JDK {asked}" if asked else " the JDK")
                    + " for Gradle itself, was removed from the copy."
                )
            self._build_one(index, folder, want.version, outcome, jdks=jdks, runtime=runtime)
            if outcome.stop is not None:
                return outcome
        return outcome

    def _repository(self, outcome: Outcome) -> bool:
        """Makes the copy a repository of one commit, once. Returns False to stop, when the image is missing."""
        if self._repository_done:
            return True
        self._repository_done = True
        result = self._run(
            [container.Mount(source=self._workdir, target=_WORK, read_only=False)],
            ["-c", _REPOSITORY_SCRIPT],
            network=container.NETWORK_NONE,
            timeout=_VERIFY_TIMEOUT,
            env={"HOME": f"{_WORK}/home", **_GIT_ENV},
        )
        if result.exit_code != 0:
            if java_build.image_missing(result.stderr):
                outcome.stop = self._missing()
                return False
            outcome.notes.append(
                "ForePass could not make the copy a git repository, so a Gradle task that calls git can fail. git"
                f" exited with status {result.exit_code}."
            )
        return True

    # The Gradle release.

    def _distribution(self, want: Wanted) -> str:
        """Readies the release under the Gradle folder, and returns "" or why it cannot."""
        version = want.version or ""
        if version in self._ready:
            return self._ready[version]
        cache = self._layout.ensure_inside(self._layout.output_root / DISTRIBUTIONS_FOLDER)
        if cache.is_symlink():
            return f"The folder {DISTRIBUTIONS_FOLDER} of the output folder is a link."
        cache.mkdir(parents=True, exist_ok=True)
        ignore = cache / ".gitignore"
        if not ignore.is_symlink():
            # The output folder may sit in the target's repository, so git ignores the releases.
            ignore.write_text("*\n", encoding="utf-8")
        folder = cache / version
        file = f"gradle-{version}-bin.zip"
        if folder.is_symlink():
            return f"The folder {DISTRIBUTIONS_FOLDER}/{version} of the output folder is a link."
        if not all((folder / name).is_file() for name in (file, f"{file}.sha256", f"{file}.asc")):
            result = self._run(
                [container.Mount(source=cache, target="/dists", read_only=False)],
                ["-c", _DOWNLOAD_SCRIPT, "forepass", version],
                network=None,
                timeout=_DOWNLOAD_TIMEOUT,
            )
            if result.exit_code != 0:
                if java_build.image_missing(result.stderr):
                    return _MISSING_IMAGE
                return self._remember(
                    version,
                    f"ForePass could not download Gradle {version} from services.gradle.org. The download exited"
                    f" with status {result.exit_code}.",
                )
        result = self._run(
            [container.Mount(source=cache, target="/dists", read_only=True)],
            ["-c", _VERIFY_SCRIPT, "forepass", version],
            network=container.NETWORK_NONE,
            timeout=_VERIFY_TIMEOUT,
        )
        if result.exit_code != 0 and java_build.image_missing(result.stderr):
            return _MISSING_IMAGE
        now = self._now if self._now is not None else time.time()
        problem = signature_problem(
            result.stdout, version, want.sha256, now=now, min_age_days=self._config.min_tool_age_days()
        )
        if problem:
            return self._remember(version, problem)
        if not extract(folder / file, self.home, version):
            return self._remember(version, f"ForePass could not extract Gradle {version}.")
        return self._remember(version, "")

    def _remember(self, version: str, problem: str) -> str:
        self._ready[version] = problem
        return problem

    # One Gradle build.

    def _build_one(
        self, index: int, folder: str, version: str, outcome: Outcome, *, jdks: tuple[int, ...], runtime: int
    ) -> None:
        shown = f"/{folder}"
        self._jdks = jdks
        self._runtime = runtime
        meta = self._workdir / "meta" / f"gradle-{index}"
        resolve_log = f"gradle-resolve-{index}.log"
        build_log = f"gradle-build-{index}.log"
        paths = ",".join(BUILD_JDK_HOMES[jdk] for jdk in jdks)
        gradle = f"sh {_HOME}/gradle-{version}/bin/gradle {_FLAGS} -Dorg.gradle.java.installations.paths={paths}"
        project = java_build.quote(f"{_SRC}/{folder}" if folder else _SRC)
        resolve = self._step(
            f"{gradle} -p {project} -I {_HOME}/init/forepass-resolve.gradle forepassResolve", resolve_log, index,
            network=None,
        )
        if resolve is not None and java_build.image_missing(resolve.stderr):
            outcome.stop = self._missing()
            return
        # The resolve step runs the target's scripts with the work folder writable, so nothing that it wrote counts.
        shutil.rmtree(meta, ignore_errors=True)
        tasks = "classes testClasses" if self._tests else "classes"
        self._step(
            f"{gradle} --offline --continue -p {project} -I {_HOME}/init/forepass-export.gradle {tasks}"
            " forepassExport",
            build_log,
            index,
            network=container.NETWORK_NONE,
        )
        exports = [parse_export(java_build.read_inside(path)) for path in _files(meta / "export")]
        exports = [item for item in exports if item.path and item.directory]
        logs = self._workdir / "logs"
        if not exports:
            reason = what_went_wrong(java_build.read_inside(logs / build_log)) or what_went_wrong(
                java_build.read_inside(logs / resolve_log)
            )
            outcome.notes.append(
                f"The Gradle build in {shown} ran Gradle {version} and wrote no project"
                + (f": {reason}" if reason else ".")
            )
            return
        outcome.read.append(folder)
        outcome.versions[folder] = version
        compiled = {
            line.strip().rstrip("/")
            for path in _files(meta / "compiled")
            for line in java_build.read_inside(path).splitlines()
            if line.strip()
        }
        log = java_build.read_inside(logs / build_log)
        reasons = failure_reasons(log, exports, self._workdir)
        skipped = sorted(
            {
                tuple(line.split("\t")[:2])
                for path in _files(meta / "skipped")
                for line in java_build.read_inside(path).splitlines()
                if line.count("\t") >= 1
            }
        )
        if skipped:
            named = prose.sentences(
                f"The task {task} asks for Java {version}" if version else f"ForePass could not tell the JDK of {task}"
                for task, version in skipped[:3]
            )
            outcome.notes.append(
                f"ForePass skipped {len(skipped)} compile task(s) in {shown} that need a JDK that the image does not"
                f" hold, so their classes are not checked. {named}"
            )
        newer = sorted(
            {
                tuple(line.split("\t")[:3])
                for path in _files(meta / "newer")
                for line in java_build.read_inside(path).splitlines()
                if line.count("\t") >= 2
            }
        )
        if newer:
            named = prose.sentences(f"The task {task} asks for Java {asked}" for task, asked, _jdk in newer[:3])
            outcome.notes.append(
                f"{len(newer)} task(s) in {shown} ask for a JDK newer than the image's JDK {max(self._jdks)}. They"
                f" ran on JDK {max(self._jdks)}, and each compile kept its release. {named}"
            )
        tasks = failed_tasks(log)
        if tasks:
            shown_tasks = prose.sentences(f"The task {task} failed: {cause}" for task, cause in tasks[:3])
            outcome.notes.append(f"Gradle reported {len(tasks)} failed task(s) in {shown}. {shown_tasks}")
            other = sorted({task for task, _ in tasks if _OTHER_COMPILE.search(task)})
            if other:
                outcome.notes.append(
                    f"{len(other)} compile(s) of Groovy, Scala, or Kotlin code failed, such as {other[0]}. Their"
                    " projects count as compiled when their Java code compiled, and the Java tools read only their"
                    " Java classes."
                )
        for export in sorted(exports, key=lambda item: item.directory):
            module_folder = _module_folder(export.directory)
            if module_folder is None:
                continue
            outcome.listed.setdefault(module_folder, dependencies_of(export))
            if export.unresolved:
                kinds = tuple(f"{name} {kind}" for name, kind in export.unresolved)
                outcome.unresolved.setdefault(module_folder, kinds)
            for jar_list in export.dependencies.values():
                for coordinates, path in jar_list:
                    outcome.artifacts.setdefault(path, coordinates)
            module = module_of(self._workdir, export, compiled, reasons, newest=max(jdks), version=version)
            if module is not None:
                outcome.modules.append(module)
                if "main" in export.compile:
                    outcome.outputs[module.folder] = export.compile["main"]
        partial = {folder: kinds for folder, kinds in outcome.unresolved.items() if folder in
                   {_module_folder(export.directory) for export in exports}}
        if partial:
            named = prose.sentences(
                f"The project /{folder} lacks {', '.join(kinds)}" for folder, kinds in sorted(partial.items())[:3]
            )
            outcome.notes.append(
                f"Gradle could not resolve {sum(len(kinds) for kinds in partial.values())} classpath(s) of"
                f" {len(partial)} project(s) in {shown}, so their dependencies are not complete. {named}"
                + (f" The first reason: {reason}." if (reason := unresolved_reason(log)) else "")
            )

    def _step(self, command: str, log: str, index: int, *, network: str | None) -> process.CommandResult | None:
        script = (
            f"set -u; mkdir -p {_WORK}/home {_WORK}/meta {_WORK}/logs; "
            f"{command} >>{_WORK}/logs/{log} 2>&1; echo \"@@exit $?\""
        )
        env = {
            "HOME": f"{_WORK}/home",
            "JAVA_HOME": BUILD_JDK_HOMES[self._runtime],
            "FOREPASS_JDKS": " ".join(str(jdk) for jdk in self._jdks),
            "FOREPASS_GRADLE_META": f"{_WORK}/meta/gradle-{index}",
            "FOREPASS_JAVAC_RECORDS": f"{_WORK}/meta/javac",
            **_GIT_ENV,
        }
        return self._run(
            [
                container.Mount(source=self._workdir, target=_WORK, read_only=False),
                container.Mount(source=self.home, target=_HOME, read_only=True),
            ],
            ["-c", script],
            network=network,
            timeout=_STEP_TIMEOUT,
            env=env,
        )

    def _run(
        self,
        mounts: list[container.Mount],
        command: list[str],
        *,
        network: str | None,
        timeout: float,
        env: dict[str, str] | None = None,
    ) -> process.CommandResult:
        argv = container.build_run_command(
            runtime=self._config.container_runtime(),
            image=self._image,
            command=command,
            mounts=mounts,
            network=network,
            workdir=_WORK if any(mount.target == _WORK for mount in mounts) else "/tmp",
            env=env or {"HOME": "/tmp"},
            entrypoint="sh",
        )
        return self._runner.run(argv, timeout=timeout)

    def _missing(self) -> java_build.JavaBuild:
        return java_build.JavaBuild(
            "none",
            base.RunnerStatus.SKIPPED,
            f"The Java build image {self._image} is not built. Build it with containers/java-build/build.sh.",
        )


_MISSING_IMAGE = "\0missing image"


def parse_export(text: str) -> _Export:
    """Returns what the export script wrote for one project. Each line holds tab-separated fields."""
    export = _Export()
    for line in text.splitlines():
        fields = line.split("\t")
        kind = fields[0]
        if kind == "project" and len(fields) >= 3:
            export.path, export.directory = fields[1], fields[2].rstrip("/")
        elif kind in ("source", "resources") and len(fields) >= 3:
            getattr(export, "sources" if kind == "source" else "resources").setdefault(fields[1], []).append(
                fields[2].rstrip("/")
            )
        elif kind in ("classes", "other-source") and len(fields) >= 3:
            getattr(export, "classes" if kind == "classes" else "other_sources").setdefault(fields[1], []).append(
                fields[2].rstrip("/")
            )
        elif kind in ("compile", "generated") and len(fields) >= 3:
            getattr(export, kind).setdefault(fields[1], fields[2].rstrip("/"))
        elif kind == "release" and len(fields) >= 3:
            export.release, export.target = fields[1].strip(), fields[2].strip()
        elif kind == "request" and len(fields) >= 2:
            export.request = fields[1].strip()
        elif kind == "dep" and len(fields) >= 5:
            export.dependencies.setdefault((fields[1], fields[2]), []).append((fields[3], fields[4]))
        elif kind == "cp" and len(fields) >= 4:
            export.classpath.setdefault((fields[1], fields[2]), []).append(fields[3])
        elif kind == "unresolved" and len(fields) >= 3:
            export.unresolved.append((fields[1], fields[2]))
        elif kind == "pitest" and len(fields) >= 3 and fields[1] in PITEST_PROPERTIES:
            export.pitest.append((PITEST_PROPERTIES[fields[1]], tuple(item for item in fields[2:] if item)))
    return export


def dependencies_of(export: _Export) -> tuple[tuple[str, str], ...]:
    """Returns each group:artifact:version of a project and its Maven scope, from the classpaths that hold it.

    A dependency of both the main compile and the main runtime classpath is `compile`. One of the main compile
    classpath only, such as a `compileOnly` one, is `provided`. One of the main runtime classpath only is `runtime`.
    One of another source set only, such as `test`, `integrationTest`, or `testFixtures`, is `test`.
    """
    ordered: list[str] = []
    keys = [*_CLASSPATHS, *sorted(key for key in export.dependencies if key not in _CLASSPATHS)]
    for key in keys:
        for coordinates, _path in export.dependencies.get(key, ()):
            if coordinates not in ordered:
                ordered.append(coordinates)
    main_compile = {item for item, _path in export.dependencies.get(("main", "compile"), ())}
    main_runtime = {item for item, _path in export.dependencies.get(("main", "runtime"), ())}
    found: list[tuple[str, str]] = []
    for coordinates in ordered:
        compile_side = coordinates in main_compile
        runtime_side = coordinates in main_runtime
        if compile_side and runtime_side:
            scope = "compile"
        elif compile_side:
            scope = "provided"
        elif runtime_side:
            scope = "runtime"
        else:
            scope = "test"
        found.append((coordinates, scope))
    return tuple(found)


def module_of(
    workdir: Path,
    export: _Export,
    compiled: set[str],
    reasons: Mapping[str, str],
    *,
    newest: int = _JDK,
    version: str = "",
) -> java_build.JavaModule | None:
    """Returns the module of a Java project, or None for a project with no Java source."""
    folder = _module_folder(export.directory)
    if folder is None:
        return None
    sources = _existing(workdir, [*export.sources.get("main", ()), export.generated.get("main", "")])
    test_sources = _existing(workdir, [*export.sources.get("test", ()), *export.other_sources.get("test", ())])
    # A project with no Java file, such as one of Kotlin or of resources, has nothing for the Java tools.
    if not _holds_java(workdir, _existing(workdir, export.sources.get("main", ()))):
        return None
    release = export.release or export.target or None
    main = export.compile.get("main", "")
    test = export.compile.get("test", "")
    own = {main, test, *export.classes.get("main", ()), *export.classes.get("test", ())}

    def built_folder(entry: str) -> Path | None:
        path = java_build.host_path(workdir, entry)
        if entry in compiled and path is not None and path.is_dir() and java_build.resolves_inside(path, workdir):
            return path
        return None

    # The module's own class folders of other languages, which compiled in this run, such as the folder of its
    # Spock tests. Gradle's test task reads them before the main ones, and the analyzing tools never do (#483).
    other_tests = [path for entry in export.classes.get("test", ()) if entry != test
                   if (path := built_folder(entry)) is not None]
    other_main = [path for entry in export.classes.get("main", ()) if entry != main
                  if (path := built_folder(entry)) is not None]
    classpath: list[Path] = []
    # Gradle keeps a source set's resources apart from its classes, and its classpath configurations name neither.
    # A test that loads a file of its resources, such as an SQL script, finds it as Gradle's own test task does:
    # the test resources, then the main resources, before each dependency.
    for name in ("test", "main"):
        for entry in export.resources.get(name, ()):
            path = java_build.host_path(workdir, entry.rstrip("/"))
            if path is not None and path.is_dir() and java_build.resolves_inside(path, workdir) \
                    and path not in classpath:
                classpath.append(path)
    for key in _CLASSPATHS:
        for entry in export.classpath.get(key, ()):
            path = java_build.host_path(workdir, entry.rstrip("/"))
            if entry.rstrip("/") in own or path is None or path in classpath:
                continue
            if path.exists() and java_build.resolves_inside(path, workdir):
                classpath.append(path)
    classes = java_build.host_path(workdir, main) if main else None
    built = (
        main in compiled and classes is not None and classes.is_dir() and java_build.resolves_inside(classes, workdir)
    )
    test_classes = java_build.host_path(workdir, test) if test else None
    test_built = (
        test in compiled and test_classes is not None and test_classes.is_dir()
        and java_build.resolves_inside(test_classes, workdir)
    )
    if not test_built and other_tests:
        # A module whose tests are all in another language, such as Spock's, has no Java test compile.
        test_classes, test_built = other_tests.pop(0), True
    if not built:
        other_tests, other_main = [], []
    reason = "" if built else _reason(export, reasons, newest, version)
    return java_build.JavaModule(
        folder=folder,
        classes=classes if built else None,
        classpath=(*other_tests, *other_main, *classpath),
        sources=tuple(sources),
        release=release,
        reason=reason,
        classpath_known=not any(key in _CLASSPATHS for key in export.unresolved),
        other_test_classes=tuple(other_tests),
        other_main_classes=tuple(other_main),
        other_sources=tuple(_existing(workdir, export.other_sources.get("main", ()))) if built else (),
        test_classes=test_classes if built and test_built else None,
        test_sources=tuple(test_sources) if built else (),
        pitest=tuple(export.pitest),
        dependencies=dependencies_of(export),
    )


def _reason(export: _Export, reasons: Mapping[str, str], newest: int, version: str) -> str:
    # The release that javac gets decides, so a toolchain of Java 27 with release 17 compiles on a JDK of the image.
    asked = export.release or export.request
    number = asked.removeprefix("1.") if asked.startswith("1.") else asked
    if number.isdigit() and int(number) > newest:
        if newest < max(java_build.JDK_HOMES) and int(number) <= max(java_build.JDK_HOMES):
            return (
                f"It asks for Java {number}. Gradle compiles for Java 25 from 9.1.0 on, and the build uses Gradle"
                f" {version or 'older than 9.1.0'}, so it did not compile."
            )
        return f"It asks for Java {number}, and the newest JDK of ForePass's build is {newest}, so it did not compile."
    return reasons.get(export.path) or "Gradle did not compile it. A task that it needs may have failed first."


def usable_jdks(version: str) -> tuple[int, ...]:
    """Returns the JDKs of the build image that a Gradle release can use, oldest first: JDK 25 from Gradle 9.1.0 on."""
    return tuple(jdk for jdk in sorted(BUILD_JDK_HOMES) if jdk <= _JDK or version_tuple(version) >= JDK25_VERSION)


def daemon_jdk(path: Path) -> int | None:
    """Returns the JDK that a daemon JVM file asks for, by its toolchainVersion, or None."""
    if path.is_symlink():
        return None
    try:
        match = _TOOLCHAIN_VERSION.search(path.read_text(encoding="utf-8", errors="replace")[:65536])
    except OSError:
        return None
    return int(match[1]) if match else None


def gradle_jdk(asked: int | None, jdks: Sequence[int]) -> int:
    """Returns the JDK that Gradle runs on: JDK 21, or the newest usable JDK when the daemon JVM file asks for more."""
    if asked is None or asked <= _JDK:
        return _JDK
    return next((jdk for jdk in jdks if jdk >= asked), max(jdks))


def failed_tasks(log: str) -> list[tuple[str, str]]:
    """Returns each task that Gradle's log reports as failed, with the deepest cause that the log gives for it."""
    lines = log.splitlines()
    found: list[tuple[str, str]] = []
    for index, line in enumerate(lines):
        match = _FAILED_TASK.search(line)
        if match is None or not line.lstrip().startswith("Execution failed") or match["task"] in dict(found):
            continue
        causes: list[str] = []
        for item in lines[index + 1 : index + 12]:
            if not item.strip() or item.startswith("* "):
                break
            text = item.strip()
            causes.append(text.removeprefix("> ").strip() if text.startswith(">") else text)
        if _GRADLE_PATH.fullmatch(match["task"]) is None:
            continue
        cause = gradle_cause(*causes) or _UNKNOWN_CAUSE
        found.append((match["task"], cause))
    return found


def gradle_cause(*lines: str) -> str:
    """Returns fixed text for the most specific cause in lines of Gradle's log, or "" for none it knows (#513)."""
    return next((fixed for words, fixed in _GRADLE_CAUSES if any(words in line for line in lines)), "")


def failure_reasons(log: str, exports: Sequence[_Export], workdir: Path | None = None) -> dict[str, str]:
    """Returns, for each project whose compile failed, the first compiler error in its folder, or Gradle's reason."""
    lines = log.splitlines()
    failed: dict[str, int] = {}
    for index, line in enumerate(lines):
        match = _FAILED_TASK.search(line)
        if match is None:
            continue
        task = match["task"]
        project, _, name = task.rpartition(":")
        if name.startswith("compile") and name.endswith("Java"):
            failed.setdefault(project or ":", index)
    directories = {export.path: export.directory for export in exports}
    errors = [match for line in lines if (match := _COMPILER_ERROR.match(line))]
    reasons: dict[str, str] = {}
    for project, index in failed.items():
        directory = directories.get(project, "")
        error = next((match for match in errors if directory and match["file"].startswith(directory + "/")), None)
        relative = error["file"].removeprefix(_SRC + "/") if error is not None else ""
        copy = workdir / "src" / relative if workdir is not None else None
        named = copy is None or (copy.is_file() and java_build.resolves_inside(copy, workdir))
        if error is not None and _JAVA_PATH.fullmatch(relative) and named:
            # javac's message can quote the target, so the reason names only the file and the line (#513).
            reasons[project] = f"It did not compile: javac reports an error in {relative} at line {error['line']}."
        else:
            reasons[project] = gradle_cause(*lines[index + 1 : index + 6]) or "Gradle could not compile it."
    return reasons


def what_went_wrong(log: str) -> str:
    """Returns the first reason that Gradle's log gives under "What went wrong", in one line, or ""."""
    lines = log.splitlines()
    for index, line in enumerate(lines):
        if line.strip() != "* What went wrong:":
            continue
        parts: list[str] = []
        for item in lines[index + 1 : index + 8]:
            if not item.strip() or item.startswith("* "):
                break
            parts.append(item)
        return gradle_cause(*parts) or _UNKNOWN_CAUSE
    return ""


def _module_folder(directory: str) -> str | None:
    if directory == _SRC:
        return ""
    if not directory.startswith(_SRC + "/") or ".." in directory.split("/"):
        return None
    return directory[len(_SRC) + 1 :]


def _existing(workdir: Path, folders: Sequence[str]) -> list[str]:
    """Returns each folder under the copy that exists, relative to the target root."""
    found: list[str] = []
    for folder in folders:
        relative = _module_folder(folder) if folder else None
        if not relative:
            continue
        path = workdir / "src" / relative
        if path.is_dir() and java_build.resolves_inside(path, workdir) and relative not in found:
            found.append(relative)
    return found


def _holds_java(workdir: Path, folders: Sequence[str]) -> bool:
    """Returns whether a source folder of the copy holds a Java file, links not followed."""
    for folder in folders:
        for directory, _subdirectories, files in os.walk(workdir / "src" / folder, followlinks=False):
            if any(name.endswith(".java") for name in files):
                return True
    return False


def _files(folder: Path) -> list[Path]:
    if not folder.is_dir() or folder.is_symlink():
        return []
    return sorted(path for path in folder.iterdir() if path.suffix == ".txt")


_UNRESOLVED = re.compile(r"^@@forepass unresolved (\S+) (\S+) (\S+): (.+)$", re.MULTILINE)


def unresolved_reason(log: str) -> str:
    """Returns the project, classpath, and first line of Gradle's reason for the first classpath it did not resolve."""
    match = _UNRESOLVED.search(log)
    if match is None:
        return ""
    path, name, kind, message = match.groups()
    if not all(_GRADLE_PATH.fullmatch(part) for part in (path, name, kind)):
        return ""
    cause = gradle_cause(message) or "Gradle gave a cause that ForePass does not know"
    return f"{path} {name} {kind}, {cause.rstrip('.')}"
