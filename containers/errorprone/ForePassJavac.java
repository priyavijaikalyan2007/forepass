// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 3f0c8d52-7a1e-4b6f-9c2d-5e8a1b4f7d63
// Created: 2026

// COMPONENT: ForePassJavac
// PURPOSE: Runs javac in process for each job of an Error Prone pass, and writes each diagnostic as one JSON line.
// SECURITY: It reads only the job folders that it is given, and it writes only into them. It opens no network.

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticListener;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/**
 * The javac driver of ForePass's Error Prone image.
 *
 * <p>Each argument is a job folder. The folder holds {@code options}, with javac options that each end in a NUL,
 * and {@code sources}, with source files that each end in a NUL. The driver compiles the sources with the options
 * and writes {@code diagnostics.jsonl}, one JSON object for each diagnostic, and {@code status}. The status is "ok" when javac
 * reports no error, "errors" when it reports one, or "crash" followed by the exception when javac or a plugin
 * throws one. A diagnostic's text names a check and quotes code, so ForePass masks it before any report.
 */
public final class ForePassJavac {

  private ForePassJavac() {}

  public static void main(String[] args) throws IOException {
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    for (String job : args) {
      run(compiler, Path.of(job));
    }
  }

  private static void run(JavaCompiler compiler, Path job) throws IOException {
    List<String> options = lines(job.resolve("options"));
    List<String> sources = lines(job.resolve("sources"));
    Path out = job.resolve("diagnostics.jsonl");
    String status;
    try (Writer writer = Files.newBufferedWriter(out, StandardCharsets.UTF_8)) {
      DiagnosticListener<JavaFileObject> listener = diagnostic -> write(writer, diagnostic);
      try (StandardJavaFileManager files = compiler.getStandardFileManager(listener, Locale.ROOT, null)) {
        Iterable<? extends JavaFileObject> units = files.getJavaFileObjectsFromStrings(sources);
        StringWriter javacOut = new StringWriter();
        Boolean ok = compiler.getTask(javacOut, files, listener, options, null, units).call();
        status = Boolean.TRUE.equals(ok) ? "ok" : "errors";
        String text = javacOut.toString().strip();
        if (!text.isEmpty()) {
          Files.writeString(job.resolve("javac.out"), text, StandardCharsets.UTF_8);
        }
      } catch (RuntimeException | Error error) {
        StringWriter trace = new StringWriter();
        error.printStackTrace(new PrintWriter(trace));
        status = "crash " + error;
        Files.writeString(job.resolve("crash.txt"), trace.toString(), StandardCharsets.UTF_8);
      }
    }
    Files.writeString(job.resolve("status"), status + "\n", StandardCharsets.UTF_8);
  }

  /**
   * Reads the entries of a job file. A NUL character ends each entry, because an option of javac can hold a line
   * break, such as an Error Prone flag list, and no argument of a process can hold a NUL.
   */
  private static List<String> lines(Path file) throws IOException {
    List<String> result = new ArrayList<>();
    for (String entry : Files.readString(file, StandardCharsets.UTF_8).split("\0")) {
      if (!entry.isEmpty()) {
        result.add(entry);
      }
    }
    return result;
  }

  private static void write(Writer writer, Diagnostic<? extends JavaFileObject> diagnostic) {
    JavaFileObject source = diagnostic.getSource();
    StringBuilder line = new StringBuilder(256);
    line.append("{\"kind\":");
    quote(line, diagnostic.getKind().name());
    line.append(",\"code\":");
    quote(line, diagnostic.getCode());
    line.append(",\"file\":");
    quote(line, source == null ? null : source.toUri().getPath());
    line.append(",\"line\":").append(diagnostic.getLineNumber());
    line.append(",\"column\":").append(diagnostic.getColumnNumber());
    line.append(",\"message\":");
    quote(line, diagnostic.getMessage(Locale.ROOT));
    line.append("}\n");
    try {
      writer.write(line.toString());
    } catch (IOException error) {
      throw new java.io.UncheckedIOException(error);
    }
  }

  private static void quote(StringBuilder out, String value) {
    if (value == null) {
      out.append("null");
      return;
    }
    out.append('"');
    for (int index = 0; index < value.length(); index++) {
      char c = value.charAt(index);
      switch (c) {
        case '"' -> out.append("\\\"");
        case '\\' -> out.append("\\\\");
        case '\n' -> out.append("\\n");
        case '\r' -> out.append("\\r");
        case '\t' -> out.append("\\t");
        default -> {
          if (c < 0x20) {
            out.append(String.format("\\u%04x", (int) c));
          } else {
            out.append(c);
          }
        }
      }
    }
    out.append('"');
  }
}
