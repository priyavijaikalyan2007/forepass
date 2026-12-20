// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 7a94c0ed-8e14-4f33-be43-11931606977b
// Created: 2026

// COMPONENT: ForePassVelocityParser
// PURPOSE: Parses Velocity templates with Velocity 2.5, and reports each template that does not parse.
// RELATES: [[ForePassVelocityParse]] [[ForePassVelocityTemplateCheck]]
// FLOW: request file -> one record per template -> RuntimeInstance.parse -> one JSON line per template
// SECURITY: Parses only. It renders no template, loads no other template, and reads only the request file.

import org.apache.velocity.Template;
import org.apache.velocity.context.InternalContextAdapter;
import org.apache.velocity.runtime.RuntimeInstance;
import org.apache.velocity.runtime.directive.Directive;
import org.apache.velocity.runtime.directive.DirectiveConstants;
import org.apache.velocity.runtime.parser.ParseException;
import org.apache.velocity.runtime.parser.TemplateParseException;
import org.apache.velocity.runtime.parser.Token;
import org.apache.velocity.runtime.parser.node.Node;

import java.io.PrintStream;
import java.io.StringReader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads a request of records, each a header line "flags TAB length TAB path" and then length bytes of UTF-8
 * template text. Each further argument names a custom directive of the application, as "name:BLOCK" or
 * "name:LINE", so a template that uses it parses as it does in the application.
 *
 * <p>For each template it prints {"checked":true,...}, or one {"rule":"syntax-error",...} line.
 */
public final class ForePassVelocity {

    private ForePassVelocity() {
    }

    /** A directive of the application that the parse must know, so its #end matches. It never renders. */
    private static final class StubDirective extends Directive {
        private final String name;
        private final int type;

        StubDirective(String name, int type) {
            this.name = name;
            this.type = type;
        }

        @Override
        public String getName() {
            return name;
        }

        @Override
        public int getType() {
            return type;
        }

        @Override
        public boolean render(InternalContextAdapter context, Writer writer, Node node) {
            return false;
        }
    }

    public static void main(String[] args) throws Exception {
        byte[] data = Files.readAllBytes(Path.of(args[0]));
        List<StubDirective> stubs = new ArrayList<>();
        for (int index = 1; index < args.length; index++) {
            String[] parts = args[index].split(":", 2);
            int type = "BLOCK".equals(parts[1]) ? DirectiveConstants.BLOCK : DirectiveConstants.LINE;
            stubs.add(new StubDirective(parts[0], type));
        }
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
            check(header[2], text, stubs, out);
        }
    }

    private static void check(String path, String text, List<StubDirective> stubs, PrintStream out) {
        // A new engine for each template, so the macros of one template never change how another parses.
        RuntimeInstance runtime = new RuntimeInstance();
        runtime.init();
        for (StubDirective stub : stubs) {
            runtime.addDirective(stub);
        }
        Template template = new Template();
        template.setName(path);
        try {
            runtime.parse(new StringReader(text), template);
        } catch (TemplateParseException error) {
            out.println(syntaxError(path, error.getLineNumber(), error.getColumnNumber(), error.getMessage()));
            return;
        } catch (ParseException error) {
            Token next = error.currentToken == null ? null : error.currentToken.next;
            if (next != null) {
                out.println(syntaxError(path, next.beginLine, next.beginColumn, error.getMessage()));
            } else {
                // Velocity turns a lexical error into a ParseException with no token. Its message holds the place.
                Matcher place = PLACE.matcher(String.valueOf(error.getMessage()));
                int line = 1;
                int column = 1;
                while (place.find()) {
                    line = Integer.parseInt(place.group(1));
                    column = Integer.parseInt(place.group(2));
                }
                out.println(syntaxError(path, line, column, error.getMessage()));
            }
            return;
        } catch (StackOverflowError error) {
            out.println("{\"skipped\":\"nested too deeply\",\"file\":" + quote(path) + "}");
            return;
        } catch (RuntimeException error) {
            // A failure of the parser itself is not a fault of the template.
            out.println("{\"skipped\":\"the parser failed\",\"file\":" + quote(path) + "}");
            return;
        }
        out.println("{\"checked\":true,\"file\":" + quote(path) + "}");
    }

    /** The place of an error in a Velocity message, such as "line 3, column 41". */
    private static final Pattern PLACE = Pattern.compile("line (\\d+), column (\\d+)");

    private static String syntaxError(String path, int line, int column, String message) {
        String first = message == null ? "" : message.split("\\R", 2)[0];
        return "{\"rule\":\"syntax-error\",\"file\":" + quote(path) + ",\"line\":" + Math.max(line, 1)
                + ",\"column\":" + Math.max(column, 1) + ",\"message\":" + quote(first) + "}";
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
