// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: ceb38e59-82d5-49f0-a9bc-f594d380d0bb
// Created: 2026

// COMPONENT: ForePassFreeMarkerParser
// PURPOSE: Parses FreeMarker templates with FreeMarker itself, in the output format that each one needs.
// RELATES: [[ForePassFreeMarkerParse]]
// FLOW: request file -> one record per template -> new Template(...) -> one JSON line per template
// SECURITY: Parses only. It renders no template, loads no other template, and reads only the request file.

import freemarker.core.OutputFormat;
import freemarker.core.ParseException;
import freemarker.core.UnregisteredOutputFormatException;
import freemarker.template.Configuration;
import freemarker.template.Template;

import java.io.PrintStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Reads a request of records, each a header line "formats TAB length TAB path" and then length bytes of
 * UTF-8 template text. The formats are a comma-separated list of FreeMarker output format names. The parser
 * tries each in turn and stops at the first that parses. It prints one JSON line per template:
 * {"checked":true,...} with the format that parsed, or {"rule":"syntax-error",...} with the error of the last
 * format, which the caller lists as the most permissive.
 */
public final class ForePassFreeMarker {

    private ForePassFreeMarker() {
    }

    public static void main(String[] args) throws Exception {
        byte[] data = Files.readAllBytes(Path.of(args[0]));
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        int position = 0;
        while (position < data.length) {
            int end = position;
            while (end < data.length && data[end] != '\n') {
                end++;
            }
            String[] header = new String(data, position, end - position, StandardCharsets.UTF_8).split("\t", 3);
            int length = Integer.parseInt(header[1]);
            String text = new String(data, end + 1, length, StandardCharsets.UTF_8);
            position = end + 1 + length;
            out.println(check(header[2], header[0].split(","), text));
        }
    }

    private static String check(String path, String[] formats, String text) {
        String lastError = null;
        for (String format : formats) {
            try {
                // Keycloak 26.8.3 sets these incompatible improvements. A parse loads no other template.
                Configuration configuration = new Configuration(Configuration.VERSION_2_3_32);
                OutputFormat outputFormat = configuration.getOutputFormat(format);
                configuration.setOutputFormat(outputFormat);
                new Template(path, null, new StringReader(text), configuration);
                return "{\"checked\":true,\"file\":" + quote(path) + ",\"format\":" + quote(format) + "}";
            } catch (ParseException error) {
                lastError = "{\"rule\":\"syntax-error\",\"file\":" + quote(path)
                        + ",\"line\":" + error.getLineNumber() + ",\"column\":" + error.getColumnNumber()
                        + ",\"format\":" + quote(format) + ",\"message\":" + quote(error.getEditorMessage()) + "}";
            } catch (UnregisteredOutputFormatException error) {
                return "{\"skipped\":\"unknown output format\",\"file\":" + quote(path) + "}";
            } catch (StackOverflowError error) {
                return "{\"skipped\":\"nested too deeply\",\"file\":" + quote(path) + "}";
            } catch (Exception error) {
                lastError = "{\"rule\":\"syntax-error\",\"file\":" + quote(path) + ",\"line\":1,\"column\":1"
                        + ",\"format\":" + quote(format) + ",\"message\":" + quote(String.valueOf(error.getMessage()))
                        + "}";
            }
        }
        return lastError;
    }

    private static String quote(String value) {
        StringBuilder builder = new StringBuilder("\"");
        String text = value == null ? "" : value;
        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);
            switch (character) {
                case '"' -> builder.append("\\\"");
                case '\\' -> builder.append("\\\\");
                case '\n' -> builder.append("\\n");
                case '\r' -> builder.append("\\r");
                case '\t' -> builder.append("\\t");
                default -> {
                    if (character < 0x20) {
                        builder.append(String.format("\\u%04x", (int) character));
                    } else {
                        builder.append(character);
                    }
                }
            }
        }
        return builder.append('"').toString();
    }
}
