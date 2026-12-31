// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 006f8fb1-43dd-4b64-a181-62b09c400cd7
// Created: 2026

// COMPONENT: ForePassDotnetRuleDefaults
// PURPOSE: Lists the default severity of each C# analyzer rule that the build loads, for the corpus inventory (#540).
// RELATES: [[ForePassDotnetRunner]], [[ForePassCorpusInventory]]

// Usage: Descriptors <file that lists one analyzer assembly per line> <SARIF log of a build>...
// Prints one line per rule and description: the rule's ID, its default severity, and whether it is enabled by
// default. Two analyzers can describe one rule in two ways, as the SDK's interop generators do for SYSLIB1057, so
// such a rule gets two lines and the reader decides. It fails when an analyzer cannot load, or when a rule that a
// build's SARIF log describes has no line, so the table is never silently partial.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.Loader;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

if (args.Length < 2)
{
    Console.Error.WriteLine("Usage: Descriptors <file that lists one analyzer assembly per line> <SARIF log>...");
    return 2;
}

var rows = new SortedSet<string>(StringComparer.Ordinal);
var failures = new List<string>();
var paths = File.ReadAllLines(args[0]).Select(line => line.Trim()).Where(line => line.Length > 0)
    .Select(Path.GetFullPath).Distinct();
foreach (var path in paths)
{
    var folder = Path.GetDirectoryName(path)!;
    var context = new AssemblyLoadContext(path);
    // An analyzer's own dependencies sit beside it. Roslyn itself comes from the tool's own reference.
    context.Resolving += (loader, name) =>
    {
        var candidate = Path.Combine(folder, name.Name + ".dll");
        return File.Exists(candidate) ? loader.LoadFromAssemblyPath(candidate) : null;
    };
    Type?[] types;
    try
    {
        types = context.LoadFromAssemblyPath(path).GetTypes();
    }
    catch (ReflectionTypeLoadException error)
    {
        // Some types need an assembly that a compile never loads, such as a code fix's workspace types. The check
        // against the SARIF log below catches an analyzer lost this way.
        types = error.Types;
    }
    catch (Exception error) when (error is BadImageFormatException or FileLoadException or FileNotFoundException)
    {
        failures.Add($"{path}: {error.Message}");
        continue;
    }

    foreach (var type in types)
    {
        if (type is null || type.IsAbstract || !typeof(DiagnosticAnalyzer).IsAssignableFrom(type)
            || type.GetCustomAttribute<DiagnosticAnalyzerAttribute>() is not { } attribute
            || !attribute.Languages.Contains(LanguageNames.CSharp) || type.GetConstructor(Type.EmptyTypes) is null)
        {
            continue;
        }

        IEnumerable<DiagnosticDescriptor> descriptors;
        try
        {
            descriptors = ((DiagnosticAnalyzer)Activator.CreateInstance(type)!).SupportedDiagnostics;
        }
        catch (Exception error)
        {
            failures.Add($"{type.FullName} in {path}: {error.GetBaseException().Message}");
            continue;
        }

        foreach (var descriptor in descriptors)
        {
            rows.Add($"{descriptor.Id}\t{descriptor.DefaultSeverity}\t{descriptor.IsEnabledByDefault}");
        }
    }
}

var described = rows.Select(row => row[..row.IndexOf('\t')]).ToHashSet(StringComparer.Ordinal);
foreach (var log in args.Skip(1))
{
    using var document = JsonDocument.Parse(File.ReadAllText(log));
    foreach (var run in document.RootElement.GetProperty("runs").EnumerateArray())
    {
        foreach (var rule in run.GetProperty("tool").GetProperty("driver").GetProperty("rules").EnumerateArray())
        {
            var id = rule.GetProperty("id").GetString()!;
            // The compiler's own warnings, such as CS8632, come from no analyzer.
            var compiler = id.StartsWith("CS", StringComparison.Ordinal) && id[2..].All(char.IsAsciiDigit);
            if (!compiler && !described.Contains(id))
            {
                failures.Add($"{id} is in {log}, but no analyzer that the list names describes it.");
            }
        }
    }
}

if (failures.Count > 0)
{
    foreach (var failure in failures)
    {
        Console.Error.WriteLine(failure);
    }

    return 1;
}

foreach (var row in rows)
{
    Console.WriteLine(row);
}

return 0;
