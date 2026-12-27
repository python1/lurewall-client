# Test report, 0.1.0 beta, 26 December 2026

Commit `3dc1b55`, on fresh GitHub-hosted virtual machines:
run 52061946284 (kept private)

| | Linux | macOS | Windows Server 2025 |
|---|---|---|---|
| Unit and live tests, passed | 100 | 103 | 66 |
| Failed | 0 | 0 | 0 |
| Skipped | 0 | 0 | 4, they need a pipe or a stop signal |
| Installing, opening, catching a read, uninstalling | no package | all 26 checks pass | all 27 checks pass, see below |

Unit tests run in both builds, so many are counted twice.

**Windows package.** In this run it got stuck at the check with a second person, who has
no administrator rights. The test script was at fault, not the client. With the script
repaired and the same client source, all 27 checks passed in run
52070650981 (kept private)
(commit `a515314`). That includes a person without administrator rights using it with no
approval, and uninstalling with two people's data to remove.

**Ten in a row, macOS.** In the same run all nine `TestPlain` tests, the ones for the
ordinary-file decoys, passed ten out of ten. On Linux they ran once.

**Windows uninstaller, fixed afterwards** (commit `7080459`, Windows only, run
52074678834 (kept private)).
It ran as administrator but trusted the decoy list and the data folder, so a prepared
list or a junction could make it delete other files. Now it doesn't. All 76 unit and
live tests passed, with the same 4 skipped. They include a crafted list, a junction as
the data folder and a junction on a decoy's path. All 35 package checks passed. They
now also run the real uninstaller against a crafted list and a junction.

**Malware that skips pipes** (`TestPlainCatchesPipeSkippers`, macOS): the version before
this one failed the test. The malware took a real secret and nothing was reported. This
version reports it.

**Found on the way and fixed:**

- Putting back only the read time hid a read. Now it raises an alert.
- The fix for that took honest reads with mmap or `rsync` for hidden ones. Now it
  doesn't. The price: on macOS, a read time set to the present moment counts as a read,
  not as tampering. One unit test expected more there and was changed.

The live tests use a separate build that can pause. The package tests use the finished
packages, where pausing does not exist.

# Earlier report, 25 December 2026

**Run 9 was not a full pass: a mistake in one new test made it fail every time on
Linux. That is corrected, and the test then passed outside GitHub, see below.** Commit `48bc3bb`, on GitHub-hosted virtual machines:
run 51894727150 (kept private)

| | Linux | macOS 26 | Windows Server 2025 |
|---|---|---|---|
| Unit tests | 25 of 25 pass | 26 of 26 pass | 20 of 20 pass |
| Unit tests with the race detector | pass | pass | not run |
| Live attack tests | 30 pass, **1 failed** | 31 of 31 pass | 26 pass, 4 skipped |
| Pausing | locked off | locked off | locked off |

Ten times each. Nine out of ten would count as a failure:

| | Linux | macOS | Windows |
|---|---|---|---|
| `TestBlamesOnlyTheCulprit` | 10 of 10 | 10 of 10 | 10 of 10 |
| `TestNeverPauseList` | 10 of 10 | 10 of 10 | 10 of 10 |
| `TestFixRepeatedReadsAreLimited` | 10 of 10 | 10 of 10 | needs a pipe |
| `TestRepeatedOrdinaryReads` | 10 of 10 | 10 of 10 | 10 of 10 |
| `TestFixReadOnlyFolderIsReported` | 10 of 10 | 10 of 10 | needs a pipe |
| `TestFixSlowReaderIsNamed` | 10 of 10 | 10 of 10 | needs a pipe |
| `TestFixWholeFolderIsReported` | 10 of 10 | 10 of 10 | 10 of 10 |
| `TestFixNoOldPipesLeft` | **0 of 10** | 10 of 10 | needs a pipe |

- **The Linux failure, corrected since:** Linux cuts program names to 15 letters. The
  test started `before-both-crash` and waited for that name, while the client
  rightly reported `before-both-cra`. The test then went on, and its checks for
  pipes left after quitting, a crash of the client, and a crash of client and guard
  found nothing wrong. The name is now `both-crash`. Nothing else in the code changed.
- **macOS:** GitHub dropped the first try of the main job before it started, because
  no Mac was free. Only that job was run again.

## Do read times show a read on macOS?

Checked by a standalone program with fake files, on one Mac (macOS 27.2.1, APFS),
ten tries each unless noted. The client itself was not run there.

| | Result |
|---|---|
| **Noticed, 10 of 10** | `cat`, `grep -r`, `cp`, `cp -R`, `tar`, `rsync`, `ditto --noclone`, `zip`, `curl file://`, `base64`, `head -c 1`, `openssl`, Python (read, mmap, `shutil.copy`), Node (`readFile`, `copyFile`), Go, C (read, one byte, mmap, uncached, `copyfile`) |
| **Missed, 0 of 10** | `cp -c`, plain `ditto` and a clone read later: these clone the file and read nothing. A program that first switches off its own read times: no trace at all |
| Also missed | Apple's own file-copy function, which clones too (tried by hand) |
| Only the first read shows | until the file is set up again, which the client does |
| **Set off without a thief** | Quick Look, the `file` command, and Spotlight for visible files in visible folders. Spotlight left hidden files and folders alone |
| Quiet | `ls -la`, `stat`, `find`, `du`, `mdls`, `xattr -l`, `tmutil isexcluded`, opening without reading |
| Other disks | HFS+ records reads. ExFAT does not |
| Not tested | a copy made in Finder (the tries timed out), a real Time Machine backup (no backup disk), other companies' antivirus (none installed) |

Cloning is still caught, because macOS leaves a mark on the original.

**Putting the read time back. The first answer here was wrong.** The first check
found that the change time gave it away 10 times out of 10. It had only tried
setting the read time together with the last-change time. A failing unit test in the
first GitHub run led to a second check:

| How the read time was put back | Change time moved | Kernel file watch reported it |
|---|---|---|
| Together with the last-change time | 10 of 10 | 10 of 10 |
| Only the read time (`utimensat`) | **0 of 10** | 10 of 10 |
| Only the read time (`setattrlist`) | **0 of 10** | 10 of 10 |
| `touch -a -t` | **0 of 10** | 10 of 10 |

So the client now uses that file watch as well. It needs no administrator, and
stayed silent for reading, listing, opening and cloning.

## Checked outside GitHub

After that correction, the tests were run on Linux as a normal user, outside GitHub
and outside this repository. There is no GitHub run to look at for these results:

- Live attack tests: 31 of 31 pass.
- All eight repeated tests: 10 of 10 each, `TestFixNoOldPipesLeft` included.
- A decoy on a separate filesystem passed, on Linux only: the home folder was on ext
  and the project folder on tmpfs. It was not a physical second disk. The read was
  reported, opening the old pipe beside the decoy got an answer, nothing hung, and
  the old pipe was gone within 3 seconds. The unit test only simulates this case.

## The missing decoy of run 8

In run 8 `TestSwapLeavesNoGap` failed once on macOS: 1 of 19,816 looks did not find
the decoy while its pipe was being swapped. This was reproduced on a Mac under heavy
load, with only that test and small standalone programs:

| | Misses | Looks |
|---|---|---|
| The test, old pipe deleted right after the swap | 46 | 74.8 million |
| The test, as the client works now | 0 | 80.6 million |
| Standalone, as the client works now | 0 | 54.3 million |

The error was always "no such file", and looking again at once found the decoy. The
likely cause is that macOS finds the old pipe by name and then can't read its
details because it was just deleted. That was not proven inside macOS. The client
now deletes an old pipe about two seconds later, from its own data folder. No misses
makes the fault much less likely. It does not prove that it can never happen.

## About these tests

The live tests `TestFixReadOnlyFolderIsReported` (as an ordinary user) and
`TestFixSlowReaderIsNamed`, both failed on the client as it was at `cd8961a`, on
Linux and on macOS.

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
| 6 | Everything passed, but a review then found that reads in a locked folder were never reported. |
| 7 | `TestNeverPauseList` passed 9 of 10 on Windows, see "Unexplained". The ten-times job on macOS never started, because no Mac was free. |
| 8 | Everything passed ten of ten, but one unit test failed once on macOS, see "The missing decoy of run 8". |
| 9 | See above. |

The Windows hang was most likely a walk up the process tree that never ended when a
process ID was reused. That fault was real and is fixed, but no trace from run 4
proves it was the cause.

## Not tested yet

- A real approval prompt on Windows, asked for by a standard user.
- A real Windows sign-out or shutdown (only its messages are sent).
- Notifications on a real desktop.
- The Windows helper's warning when it can't read the Security log.

## Unexplained

In run 4 on macOS, `TestBlamesOnlyTheCulprit` said an innocent neighbour was
frozen and `TestNeverPauseList` said `MsMpEng` was paused. The client had recorded
an alert for `MsMpEng`, not a pause, and it was running again moments later. For
the neighbour there is no such evidence either way. The cause was not found. Since
then the tests write their heartbeat in one step, and a test that sees a freeze
compares the client's signed pause list with the system's own process state. This
is not counted as fixed.

In run 7 on Windows, `TestNeverPauseList` said a protected program stood still
after its hostile parent was stopped. The beat values were not recorded. Windows
said none of its threads was suspended, and the client's log does not list it as
paused. The check then took a failed file read for a frozen program, which would
look exactly like this. Now a failed read is an error of its own, and every beat is
recorded. In run 8 the test passed 10 of 10, and no read failed. The cause in run 7
is still not known.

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
