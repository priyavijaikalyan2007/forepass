// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 8d41c2e6-95b3-4f7a-b0e8-2c6a7f13d954
// Created: 2026

// COMPONENT: ForePassChecks
// PURPOSE: Prints each Error Prone check of the image, with its severity, default state, tags, and other names.
// SECURITY: It reads only the Error Prone jar on its classpath. It reads no target file and opens no network.

import com.google.errorprone.BugCheckerInfo;
import com.google.errorprone.scanner.BuiltInCheckerSuppliers;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Prints one line for each built-in check of Error Prone: its name, its default severity, "on" when Error Prone
 * runs it by default or "off", then "tags=" with its tags, "names=" with its other names, which a
 * {@code @SuppressWarnings} value can also use, and "unsuppressible" when no {@code @SuppressWarnings} turns it
 * off. ForePass's data file of checks holds the same lines, and an image test compares the two, so a new Error Prone
 * version cannot add a check that has no row.
 */
public final class ForePassChecks {

  private ForePassChecks() {}

  public static void main(String[] args) {
    Set<String> enabled =
        Stream.concat(
                BuiltInCheckerSuppliers.ENABLED_ERRORS.stream(),
                BuiltInCheckerSuppliers.ENABLED_WARNINGS.stream())
            .map(BugCheckerInfo::canonicalName)
            .collect(Collectors.toSet());
    TreeMap<String, String> lines = new TreeMap<>();
    for (BugCheckerInfo info : BuiltInCheckerSuppliers.allChecks().getAllChecks().values()) {
      String name = info.canonicalName();
      StringBuilder line = new StringBuilder(name);
      line.append(' ').append(info.defaultSeverity()).append(' ').append(enabled.contains(name) ? "on" : "off");
      if (!info.getTags().isEmpty()) {
        line.append(" tags=").append(String.join(",", info.getTags().stream().sorted().toList()));
      }
      List<String> others = info.allNames().stream().filter(other -> !other.equals(name)).sorted().toList();
      if (!others.isEmpty()) {
        line.append(" names=").append(String.join(",", others));
      }
      if (!info.supportsSuppressWarnings()) {
        line.append(" unsuppressible");
      }
      lines.put(name, line.toString());
    }
    lines.values().forEach(System.out::println);
  }
}
