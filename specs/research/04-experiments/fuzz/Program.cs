// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 6d62bb31-b190-43cc-99c6-85dbcd3c6bc3
// Created: 2026

// AGENT: Research step 4 experiment. Fuzz harness for the Knobby query
// language. Each input is query text. The harness checks one property: the
// parser returns errors instead of throwing. An exception is a crash, and
// AFL++ records the input.
//
// The first version also checked that the standard spelling is stable. That
// check was wrong: StandardPrinter.Print needs a bound query, and binding
// needs a catalog of the tenant's keys. All 55 of its other crashes came
// from that mistake.

using System.Text;
using Knobby.QueryLanguage.Limits;
using Knobby.QueryLanguage.Parsing;
using SharpFuzz;

namespace ForePass.Research.Fuzz;

/// <summary>
/// Entry point that AFL++ starts.
/// </summary>
public static class Program
{
    /// <summary>
    /// Runs the harness under SharpFuzz, or checks one file when given a path.
    /// </summary>
    /// <param name="args">An optional path to one input, to replay a crash.</param>
    public static void Main(string[] args)
    {
        if (args.Length == 1)
        {
            Check(File.ReadAllBytes(args[0]));
            return;
        }

        Fuzzer.OutOfProcess.Run(stream =>
        {
            using var memory = new MemoryStream();
            stream.CopyTo(memory);
            Check(memory.ToArray());
        });
    }

    private static void Check(byte[] input)
    {
        var text = Encoding.UTF8.GetString(input);

        // The API refuses text over the length limit before parsing.
        if (QueryLimits.Default.LengthError(text) is not null)
        {
            return;
        }

        _ = QueryText.Parse(text);
    }
}
