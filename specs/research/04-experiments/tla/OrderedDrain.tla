\* SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
\* SPDX-FileCopyrightText: 2026 Outcrop Inc
\* SPDX-License-Identifier: GPL-3.0-or-later
\* Repository: forepass
\* File GUID: 9e3866a7-0053-4424-91bf-f8704e28f1b2
\* Created: 2026

\* AGENT: Research step 4 experiment. A model of the ordered drain in the
\* Knobby class PendingJobTableQueue (DrainPartitionExclusivelyAsync). The
\* model comes from the code and its comments, at Knobby commit 37d949d3.
\* It checks the claim of specs/background-execution.spec.md, section 5:
\* "Ordered mode, N workers, one partition: strict created_at order".
\*
\* Mapping to the code:
\*   Acquire        pg_try_advisory_xact_lock in a new transaction
\*   Claim          ClaimOrderedAsync: oldest rows that are pending, not
\*                  consumed, and not under a lease (locked_until < NOW())
\*   Succeed        processAsync, AckInTransactionAsync, then commit
\*   FailCommit     the catch block commits the claim, so attempts and
\*                  locked_until persist, and the advisory lock is released
\*   FailRelease    FailAsync for each job, after the commit: clears
\*                  locked_until, and sets status to dead at MaxAttempts
\*   Rollback       a crash or a cancellation before commit
\*   CrashAfterFail a crash between the commit and FailAsync
\*   Expire         time passes and a lease ends
\*
\* One partition is modelled, because the lock and the claim are per
\* partition. Jobs are numbered in created_at order.

---- MODULE OrderedDrain ----
EXTENDS Naturals, FiniteSets

CONSTANTS
    Drainers,       \* the processes that drain the partition
    NumJobs,        \* rows in the partition
    BatchSize,      \* options.BatchSize
    MaxAttempts,    \* options.MaxAttempts
    StopAtLeased,   \* TRUE models a candidate fix: the claim stops at an
                    \* older row that is still under a lease
    None

Jobs == 1..NumJobs

VARIABLES
    consumed,   \* consumed_at IS NOT NULL
    dead,       \* status = 'dead'
    attempts,   \* committed value of attempts
    leased,     \* committed locked_until is in the future
    lock,       \* holder of the advisory lock, or None
    pc,         \* step of each drainer
    batch       \* rows each drainer has claimed

vars == <<consumed, dead, attempts, leased, lock, pc, batch>>

TypeOK ==
    /\ consumed \in [Jobs -> BOOLEAN]
    /\ dead \in [Jobs -> BOOLEAN]
    /\ attempts \in [Jobs -> Nat]
    /\ leased \in [Jobs -> BOOLEAN]
    /\ lock \in Drainers \cup {None}
    /\ pc \in [Drainers -> {"idle", "locked", "processing", "failing"}]
    /\ batch \in [Drainers -> SUBSET Jobs]

Open(j) == ~consumed[j] /\ ~dead[j]

\* The WHERE clause of ClaimOrderedAsync.
Eligible(j) == Open(j) /\ ~leased[j]

Claimable ==
    IF StopAtLeased
    THEN {j \in Jobs : Eligible(j) /\ \A i \in 1..(j - 1) : ~(Open(i) /\ leased[i])}
    ELSE {j \in Jobs : Eligible(j)}

\* ORDER BY created_at LIMIT BatchSize.
Oldest(S, k) == {j \in S : Cardinality({i \in S : i < j}) < k}

Init ==
    /\ consumed = [j \in Jobs |-> FALSE]
    /\ dead = [j \in Jobs |-> FALSE]
    /\ attempts = [j \in Jobs |-> 0]
    /\ leased = [j \in Jobs |-> FALSE]
    /\ lock = None
    /\ pc = [d \in Drainers |-> "idle"]
    /\ batch = [d \in Drainers |-> {}]

Acquire(d) ==
    /\ pc[d] = "idle"
    /\ lock = None
    /\ lock' = d
    /\ pc' = [pc EXCEPT ![d] = "locked"]
    /\ UNCHANGED <<consumed, dead, attempts, leased, batch>>

Claim(d) ==
    /\ pc[d] = "locked"
    /\ LET b == Oldest(Claimable, BatchSize) IN
        IF b = {}
        THEN /\ lock' = None
             /\ pc' = [pc EXCEPT ![d] = "idle"]
             /\ UNCHANGED <<consumed, dead, attempts, leased, batch>>
        ELSE /\ batch' = [batch EXCEPT ![d] = b]
             /\ pc' = [pc EXCEPT ![d] = "processing"]
             /\ UNCHANGED <<consumed, dead, attempts, leased, lock>>

Succeed(d) ==
    /\ pc[d] = "processing"
    /\ consumed' = [j \in Jobs |-> consumed[j] \/ j \in batch[d]]
    /\ attempts' = [j \in Jobs |-> IF j \in batch[d] THEN attempts[j] + 1 ELSE attempts[j]]
    /\ leased' = [j \in Jobs |-> IF j \in batch[d] THEN FALSE ELSE leased[j]]
    /\ lock' = None
    /\ pc' = [pc EXCEPT ![d] = "idle"]
    /\ batch' = [batch EXCEPT ![d] = {}]
    /\ UNCHANGED dead

FailCommit(d) ==
    /\ pc[d] = "processing"
    /\ attempts' = [j \in Jobs |-> IF j \in batch[d] THEN attempts[j] + 1 ELSE attempts[j]]
    /\ leased' = [j \in Jobs |-> leased[j] \/ j \in batch[d]]
    /\ lock' = None
    /\ pc' = [pc EXCEPT ![d] = "failing"]
    /\ UNCHANGED <<consumed, dead, batch>>

FailRelease(d) ==
    /\ pc[d] = "failing"
    /\ leased' = [j \in Jobs |-> IF j \in batch[d] THEN FALSE ELSE leased[j]]
    /\ dead' = [j \in Jobs |-> dead[j] \/ (j \in batch[d] /\ attempts[j] >= MaxAttempts)]
    /\ pc' = [pc EXCEPT ![d] = "idle"]
    /\ batch' = [batch EXCEPT ![d] = {}]
    /\ UNCHANGED <<consumed, attempts, lock>>

Rollback(d) ==
    /\ pc[d] \in {"locked", "processing"}
    /\ lock' = None
    /\ pc' = [pc EXCEPT ![d] = "idle"]
    /\ batch' = [batch EXCEPT ![d] = {}]
    /\ UNCHANGED <<consumed, dead, attempts, leased>>

CrashAfterFail(d) ==
    /\ pc[d] = "failing"
    /\ pc' = [pc EXCEPT ![d] = "idle"]
    /\ batch' = [batch EXCEPT ![d] = {}]
    /\ UNCHANGED <<consumed, dead, attempts, leased, lock>>

Expire(j) ==
    /\ leased[j]
    /\ leased' = [leased EXCEPT ![j] = FALSE]
    /\ UNCHANGED <<consumed, dead, attempts, lock, pc, batch>>

Next ==
    \/ \E d \in Drainers :
        \/ Acquire(d) \/ Claim(d) \/ Succeed(d) \/ FailCommit(d)
        \/ FailRelease(d) \/ Rollback(d) \/ CrashAfterFail(d)
    \/ \E j \in Jobs : Expire(j)

Spec == Init /\ [][Next]_vars

\* The property of the spec: a row is sealed only after every older row is
\* sealed or dead. Dead rows may be skipped, as section 4 of the spec says.
OrderPreserved ==
    \A j \in Jobs : consumed[j] => \A i \in 1..(j - 1) : consumed[i] \/ dead[i]

\* Keeps the state space finite. A crash after a failed commit can repeat.
AttemptsLimit == \A j \in Jobs : attempts[j] <= MaxAttempts + 1

====
