// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 883d14e8-ab66-46a4-b668-6c9623a31a85
// Created: 2026

// COMPONENT: ForePassTemplateJsCheck
// PURPOSE: Compiles each Nunjucks, Handlebars, and EJS template of a target, without rendering it.
// RELATES: [[ForePassTemplateJsRunner]]
// FLOW: JSON request -> nunjucks compile, Handlebars precompile, or ejs-lint per file -> JSON lines
// SECURITY: Each tool parses or compiles to source and never runs it, so no template code runs. The check
//           reads only its request, at one fixed path, which carries the text of each template.

// The request is a JSON file at a fixed path. It holds the templates, each with
// its path, engine, and text, and the tags and filters that the application adds. The check prints one JSON
// line for each finding:
//
// - Nunjucks: `nunjucks.syntax-error`, and `nunjucks.unknown-tag` and
//   `nunjucks.unknown-filter` for a name that neither Nunjucks nor the request
//   knows. The check then accepts the name, so a defect after it still shows.
//   A tag has an end tag when the file holds `end<name>`.
// - Handlebars: `handlebars.syntax-error`.
// - EJS: `ejs-lint.syntax-error`, for a tag or embedded JavaScript
//   that does not parse.

import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import ejsLint from 'ejs-lint';

const require = createRequire(import.meta.url);
const nunjucks = require('nunjucks');
const nunjucksFilters = require('nunjucks/src/filters');
const Handlebars = require('handlebars');

// The runner writes the request here. Its inputs folder is the only mount.
const REQUEST = '/forepass-inputs/template-js.json';
const MAX_ROUNDS = 50;
const UNKNOWN_TAG = /unknown block tag: (\S+)/;
const END_TAG = /{%-?\s*end(\w+)/g;

// An extension that accepts each named tag, and checks the body of a paired one.
function stubExtension(tags, source) {
  const ends = new Set([...source.matchAll(END_TAG)].map((match) => match[1]));
  return {
    tags: [...tags],
    parse(parser, nodes) {
      const token = parser.nextToken();
      while (parser.peekToken() && parser.peekToken().type !== 'block-end') {
        parser.nextToken();
      }
      parser.advanceAfterBlockEnd(token.value);
      if (ends.has(token.value)) {
        const body = parser.parseUntilBlocks(`end${token.value}`);
        parser.advanceAfterBlockEnd();
        return body;
      }
      return new nodes.NodeList(token.lineno, token.colno, []);
    },
  };
}

// Yields each filter name in a parsed Nunjucks template, with its one-based line.
function* filterNames(node, nodes) {
  if (!node || typeof node !== 'object') return;
  if (node instanceof nodes.Filter && node.name && typeof node.name.value === 'string') {
    yield { name: node.name.value, line: (node.lineno ?? 0) + 1 };
  }
  for (const field of node.fields || []) yield* filterNames(node[field], nodes);
  if (Array.isArray(node.children)) for (const child of node.children) yield* filterNames(child, nodes);
}

// A Nunjucks error carries a one-based line, as its parser adds one before it throws. An error with no
// line, such as "unexpected end of file", is at the last line, where the parser stopped.
function lineOf(error, source) {
  if (Number.isInteger(error.lineno) && error.lineno > 0) return error.lineno;
  const match = /\[Line (\d+)/.exec(error.message || '');
  return match ? Number(match[1]) : source.replace(/\n$/, '').split('\n').length;
}

function shortMessage(error) {
  const text = String(error.message || error);
  const lines = text.split('\n').map((line) => line.trim()).filter(Boolean);
  return (lines.length > 1 && lines[0].startsWith('(') ? lines.slice(1) : lines).join(' ').slice(0, 300);
}

function checkNunjucks(file, source, request) {
  const tags = new Set(request.tags || []);
  const known = new Set([...Object.keys(nunjucksFilters), ...(request.filters || [])]);
  const findings = [];
  for (let round = 0; round < MAX_ROUNDS; round += 1) {
    const extension = stubExtension(tags, source);
    let tree;
    try {
      tree = nunjucks.parser.parse(source, tags.size ? [extension] : [], {});
      nunjucks.compiler.compile(source, [], tags.size ? [extension] : [], file, {});
    } catch (error) {
      const match = UNKNOWN_TAG.exec(error.message || '');
      const name = match ? match[1] : null;
      if (!name || tags.has(name) || name.startsWith('end')) {
        const message = shortMessage(error);
        findings.push({ file, line: lineOf(error, source), rule: 'nunjucks.syntax-error', message });
        return findings;
      }
      tags.add(name);
      const message = `unknown block tag: ${name}`;
      findings.push({ file, line: lineOf(error, source), rule: 'nunjucks.unknown-tag', name, message });
      continue;
    }
    const reported = new Set();
    for (const { name, line } of filterNames(tree, nunjucks.nodes)) {
      if (!known.has(name) && !reported.has(name)) {
        reported.add(name);
        findings.push({ file, line, rule: 'nunjucks.unknown-filter', name, message: `filter not found: ${name}` });
      }
    }
    return findings;
  }
  return findings;
}

// A Handlebars parse error quotes the source line and a caret. The finding keeps only the first line and
// the expected tokens, so no target text reaches a report.
function handlebarsMessage(error) {
  const lines = String(error.message || error).split('\n').map((line) => line.trim()).filter(Boolean);
  if (lines.length >= 3 && lines[0].startsWith('Parse error')) return `${lines[0]} ${lines[lines.length - 1]}`;
  return lines.join(' ').slice(0, 300);
}

function checkHandlebars(file, source) {
  try {
    Handlebars.precompile(source);
    return [];
  } catch (error) {
    const match = /line (\d+)/i.exec(error.message || '');
    const line = Number.isInteger(error.lineNumber) ? error.lineNumber : match ? Number(match[1]) : 1;
    return [{ file, line, rule: 'handlebars.syntax-error', message: handlebarsMessage(error).slice(0, 300) }];
  }
}

// The line of the first `<%` that no `%>` closes, for an EJS error that names no line.
function unclosedTagLine(source) {
  let index = 0;
  for (;;) {
    const open = source.indexOf('<%', index);
    if (open < 0) return 1;
    const close = source.indexOf('%>', open + 2);
    if (close < 0) return source.slice(0, open).split('\n').length;
    index = close + 2;
  }
}

function checkEjs(file, source) {
  let error;
  try {
    // An EJS template that uses `await` is compiled as async, so `await` parses outside a function.
    error = ejsLint(source, { await: true });
  } catch (thrown) {
    return [{ file, line: unclosedTagLine(source), rule: 'ejs-lint.syntax-error', message: shortMessage(thrown) }];
  }
  if (!error) return [];
  const message = String(error.annotated || error.message || error).split('\n').filter(Boolean).pop() || '';
  return [{ file, line: error.line || 1, rule: 'ejs-lint.syntax-error', message: message.trim().slice(0, 300) }];
}

const CHECKS = { nunjucks: checkNunjucks, handlebars: checkHandlebars, ejs: checkEjs };

function main() {
  const request = JSON.parse(readFileSync(REQUEST, 'utf8'));
  for (const { file, engine, text } of request.files || []) {
    if (typeof text !== 'string' || !CHECKS[engine]) {
      console.log(JSON.stringify({ file, skipped: 'unreadable' }));
      continue;
    }
    for (const finding of CHECKS[engine](file, text, request)) console.log(JSON.stringify(finding));
    console.log(JSON.stringify({ file, checked: true }));
  }
}

main();
