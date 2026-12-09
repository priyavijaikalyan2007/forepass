// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 511327e7-58a1-4def-88fd-724ab9bd1373
// Created: 2026

// AGENT: Research step 4 experiment. Coyote tests that explore task
// interleavings of the Knobby class SessionRefreshLock. Each test states one
// property. Coyote runs each test many times with different schedules.

using KnobbyApi.Services.Auth;
using Microsoft.Coyote.Specifications;
using Microsoft.Coyote.SystematicTesting;

namespace ForePass.Research.Coyote;

/// <summary>
/// Properties of <see cref="SessionRefreshLock"/> under concurrent use.
/// </summary>
public static class SessionRefreshLockTests
{
    /// <summary>
    /// At most one holder for a session at a time. The map is empty when all
    /// holders have released.
    /// </summary>
    [Test]
    public static async Task MutualExclusionAndCleanup()
    {
        var refreshLock = new SessionRefreshLock();
        var inside = 0;

        async Task HoldAsync()
        {
            await using (await refreshLock.AcquireAsync("session-a"))
            {
                inside++;
                Specification.Assert(inside == 1, $"{inside} holders share one session lock.");
                await Task.Yield();
                inside--;
            }
        }

        // An array, because Coyote 1.7.11 does not control the ReadOnlySpan
        // overload that .NET 9 added for Task.WhenAll(a, b, c).
        await Task.WhenAll(new[] { HoldAsync(), HoldAsync(), HoldAsync() });

        Specification.Assert(
            refreshLock.ActiveKeyCount == 0,
            $"{refreshLock.ActiveKeyCount} entries remain after every holder released.");
    }

    /// <summary>
    /// A waiter that is cancelled leaves no entry behind, and does not break
    /// mutual exclusion for the waiters that remain.
    /// </summary>
    [Test]
    public static async Task CancelledWaiterLeavesNoEntry()
    {
        var refreshLock = new SessionRefreshLock();
        var inside = 0;
        using var cancellation = new CancellationTokenSource();

        async Task HoldAsync(CancellationToken token)
        {
            try
            {
                await using (await refreshLock.AcquireAsync("session-a", token))
                {
                    inside++;
                    Specification.Assert(inside == 1, $"{inside} holders share one session lock.");
                    await Task.Yield();
                    inside--;
                }
            }
            catch (OperationCanceledException)
            {
                // The cancelled waiter is expected to stop here.
            }
        }

        var first = HoldAsync(CancellationToken.None);
        var cancelled = HoldAsync(cancellation.Token);
        var cancel = Task.Run(() => cancellation.Cancel());
        var last = HoldAsync(CancellationToken.None);

        await Task.WhenAll(new[] { first, cancelled, cancel, last });

        Specification.Assert(
            refreshLock.ActiveKeyCount == 0,
            $"{refreshLock.ActiveKeyCount} entries remain after a cancelled wait.");
    }

    /// <summary>
    /// A new caller that arrives while the last holder releases never gets a
    /// disposed semaphore.
    /// </summary>
    [Test]
    public static async Task ArrivalDuringReleaseUsesLiveEntry()
    {
        var refreshLock = new SessionRefreshLock();

        async Task HoldOnceAsync()
        {
            try
            {
                await using (await refreshLock.AcquireAsync("session-a"))
                {
                    await Task.Yield();
                }
            }
            catch (ObjectDisposedException exception)
            {
                Specification.Assert(false, $"A caller used a disposed entry: {exception.Message}");
            }
        }

        var holders = Enumerable.Range(0, 4).Select(_ => Task.Run(HoldOnceAsync)).ToArray();
        await Task.WhenAll(holders);

        Specification.Assert(
            refreshLock.ActiveKeyCount == 0,
            $"{refreshLock.ActiveKeyCount} entries remain after overlapping arrivals.");
    }
}
