// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 76289304-cb2d-4353-aec4-80d02f888f31
// Created: 2026

// COMPONENT: ForePassArchUnit
// PURPOSE: Reads the class uses of class folders with ArchUnit's importer, and prints each use between two packages.
// RELATES: [[ForePassArchUnitRunner]] [[ForePassArchitectureRules]]
// FLOW: list of class folders -> ClassFileImporter -> each dependency between packages -> one JSON line per pair
// SECURITY: Reads class files only. It loads no class of the target and runs none of its code. It does not resolve
//           a missing class from its own classpath.

import com.tngtech.archunit.ArchConfiguration;
import com.tngtech.archunit.core.domain.Dependency;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Prints the uses between packages that ArchUnit reads from class folders.
 *
 * <p>The only argument is a file that lists one class folder on each line. The first output line is
 * {@code {"classes":N}}. Each later line is one pair of classes in different packages:
 * {@code {"origin":"a.B","target":"c.D","lines":[12,40],"source":"B.java"}}. A line number of 0, which ArchUnit
 * gives when the class file holds no line table, is left out. ForePass checks the rules, so this program checks
 * none.
 */
public final class ForePassArchUnit {
    // The most lines that one pair prints. ForePass shows fewer.
    private static final int MAX_LINES = 20;

    private ForePassArchUnit() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 1) {
            System.err.println("usage: ForePassArchUnit <file with one class folder on each line>");
            System.exit(2);
        }
        List<Path> folders = new ArrayList<>();
        for (String line : Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8)) {
            if (!line.isBlank()) {
                folders.add(Path.of(line.strip()));
            }
        }
        // A missing class stays a stub with its name, so a use of a library class still names its package.
        ArchConfiguration.get().setResolveMissingDependenciesFromClassPath(false);
        JavaClasses classes = new ClassFileImporter().importPaths(folders);

        Map<String, TreeSet<Integer>> lines = new TreeMap<>();
        Map<String, String> sources = new TreeMap<>();
        for (JavaClass origin : classes) {
            for (Dependency dependency : origin.getDirectDependenciesFromSelf()) {
                JavaClass target = dependency.getTargetClass().getBaseComponentType();
                if (target.isPrimitive()) {
                    continue;
                }
                String from = dependency.getOriginClass().getName();
                String to = target.getName();
                if (packageOf(from).equals(packageOf(to))) {
                    continue;
                }
                String pair = from + "\n" + to;
                TreeSet<Integer> pairLines = lines.computeIfAbsent(pair, key -> new TreeSet<>());
                int line = dependency.getSourceCodeLocation().getLineNumber();
                if (line > 0 && pairLines.size() < MAX_LINES) {
                    pairLines.add(line);
                }
                sources.putIfAbsent(pair, dependency.getSourceCodeLocation().getSourceFileName());
            }
        }

        PrintStream out = new PrintStream(System.out, false, StandardCharsets.UTF_8);
        out.println("{\"classes\":" + classes.size() + "}");
        for (Map.Entry<String, TreeSet<Integer>> entry : lines.entrySet()) {
            String[] pair = entry.getKey().split("\n", 2);
            StringBuilder json = new StringBuilder("{\"origin\":").append(quote(pair[0]))
                .append(",\"target\":").append(quote(pair[1])).append(",\"lines\":[");
            String separator = "";
            for (int line : entry.getValue()) {
                json.append(separator).append(line);
                separator = ",";
            }
            json.append("],\"source\":").append(quote(sources.get(entry.getKey()))).append('}');
            out.println(json);
        }
        out.flush();
    }

    private static String packageOf(String className) {
        int dot = className.lastIndexOf('.');
        return dot < 0 ? "" : className.substring(0, dot);
    }

    private static String quote(String value) {
        if (value == null) {
            return "null";
        }
        StringBuilder quoted = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') {
                quoted.append('\\').append(c);
            } else if (c < 0x20) {
                quoted.append(String.format("\\u%04x", (int) c));
            } else {
                quoted.append(c);
            }
        }
        return quoted.append('"').toString();
    }
}
