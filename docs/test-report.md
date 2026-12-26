# Test report, 25 December 2026

Run 6, commit `a972a7a`, on GitHub-hosted virtual machines:
run 51864885407 (kept private)

| | Linux | macOS 26 | Windows Server 2025 |
|---|---|---|---|
| Unit tests | 20 of 20 pass | 21 of 21 pass | 20 of 20 pass |
| Race detector | pass | pass | not run |
| Live attack tests | 26 of 26 pass | 26 of 26 pass | 24 pass, 4 skipped |
| Pausing | locked off | locked off | locked off |

Tests that used to fail now and then, ten times each:

| | Linux | macOS | Windows |
|---|---|---|---|
| `TestBlamesOnlyTheCulprit` | 10 of 10 | 10 of 10 | 10 of 10 |
| `TestNeverPauseList` | 10 of 10 | 10 of 10 | 10 of 10 |
| `TestFixRepeatedReadsAreLimited` | 10 of 10 | 10 of 10 | needs a pipe |
| `TestRepeatedOrdinaryReads` | 10 of 10 | 10 of 10 | 10 of 10 |

Skipped on Windows: `TestOrdinaryToolsDoNotHang`, `TestFixLeftoverNewFile` and
`TestFixRepeatedReadsAreLimited` need named pipes, which Windows decoys are not.
`TestFixShutdownReleasesPaused` needs a stop signal Windows does not have;
`TestSignOutReleasesPaused` covers that there.

Ten passes in a row make a fault that comes and goes less likely. They do not
prove it is gone.

## Earlier runs

| Run | Result |
|---|---|
| 1 | Linux passed. Windows never reported its decoys as armed. No Mac was available. |
| 2 | Linux passed. One Windows test could not start its second administrator. The Mac image had no Go. |
| 3 | macOS could not name any reader: `lsof` does not find a named pipe by its path there. |
| 4 | The Windows client hung. Linux missed some of 20 readers. macOS: see "Unexplained". |
| 5 | `TestBlamesOnlyTheCulprit` failed once on each system, because its folder was deleted while its programs still wrote to it. |
| 6 | Everything passed. |

The Windows hang was most likely a walk up the process tree that never ended when a
process ID was reused. That fault was real and is fixed, but no trace from run 4
proves it was the cause.

## Not tested yet

- A real approval prompt on Windows, asked for by a standard user.
- A real Windows sign-out or shutdown (only its messages are sent).
- Notifications on a real desktop.

## Unexplained

In run 4 on macOS, `TestBlamesOnlyTheCulprit` said an innocent neighbour was
frozen and `TestNeverPauseList` said `MsMpEng` was paused. The client had recorded
an alert for `MsMpEng`, not a pause, and it was running again moments later. For
the neighbour there is no such evidence either way. The cause was not found. Since
then the tests write their heartbeat in one step, and a test that sees a freeze
compares the client's signed pause list with the system's own process state. This
is not counted as fixed.

## The wrong-blame bug

The first build walked up to the topmost program and froze that. Reproduced in
isolation with the old build: an innocent parent stopped (state `T`, heartbeat
stuck at 1) while the log named it as the culprit. `TestBlamesOnlyTheCulprit`
now covers it with an innocent parent and an innocent neighbour.

## Lurewall's own verifier on this client's log

Lurewall commit 3ea678e (v0.5.0), its pinned signing code, unmodified.

`lurewall verify` also passes on a log from commit `cd8961a`, which names each
paused process. That was checked on Linux, outside this repository. The output
below is from an earlier log.

```
$ lurewall verify --log events.jsonl --pubkey public.key --anchors checkpoint.json
log: 10 entries verified from the start
head: seq 10 hash de28e45f06b0737a7cc9e062c76df0b83b2008c7ff4f184b591d08ec0cbbc4c9
anchors: 1 signed checkpoints, 1 match the log
last anchor that matches the log: seq 10
RESULT: OK
exit 0

# one word changed in entry 3
log: 2 entries verified from the start
head: seq 2 hash 4ad0d224385bf38363269f607070de0b56839666331d809cf8f3358ded9f30ba
FIRST BAD ENTRY: line 3 (byte offset 930), expected seq 3: bad_signature
  the signature does not match the entry under this key
  sha256 of that line: 77e3e3f6b9630cdda76e1b45fc3034e068683d5286aa398aadb7fc5a154a510c
  nothing from line 3 on is verified
anchors: none given. Without anchored checkpoints, removed entries at the end of the log, or a log rewritten by the key holder, cannot be detected.
RESULT: FAIL
exit 1

# last two entries removed
log: 8 entries verified from the start
head: seq 8 hash af10381b9fba82cc11b61b3c39da2c3d4dfe828498653dbe1100b2bcaf3987e1
anchors: 1 signed checkpoints, 0 match the log
ANCHOR PROBLEM: seq 10: log_truncated: the checkpoint names an entry the log no longer has
TRUNCATED: the log ends at seq 8, but an anchored checkpoint covers seq 10: at least 2 entries are missing from the end
last anchor that matches the log: none. No entry is covered.
RESULT: FAIL
exit 1
```
