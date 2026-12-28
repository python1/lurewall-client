# How Lurewall Client works

The technical side: how it sees a read, what it can miss, and how it is tested. To
install or remove it, see the [README](../README.md).

## What it does

1. Plants decoys such as `~/.aws/credentials.bak` and `~/.ssh/id_ed25519_backup`.
   It never overwrites a file, never uses a path a real tool reads, and removes
   every decoy when you quit.
2. One decoy read opens a warning. It never does more than that.
3. A second sign raises an alert: a second decoy, or a new outside connection.
   Different programs reading different decoys within five minutes raise one
   combined alert. That one never pauses anything.
4. Every decision goes into a signed, chained log in Lurewall's format. If
   anything is ever paused, the log names each process, with its ID and start time.

**It only alerts.** Pausing programs is not part of this version. The code for it is
left out when the program is built, and no setting brings it back. It exists only in
a separate build (`-tags pausetest`) that the live tests use on throwaway machines.
Linux is only a test platform.

If a decoy is deleted or replaced, you get an alert and it shows as not watched.
The client leaves whatever is there alone. You can put a missing decoy back, and
you can remove the decoy of a project folder.

## How the Mac version sees a read before the data goes out

A decoy on macOS is a *named pipe*, not an ordinary file. When a program opens a
pipe to read it, the system makes it wait until something writes to the other
end. The client is on that other end. So:

1. The program opens the decoy and waits.
2. The client asks macOS which process has the pipe open.
3. It applies the rule and records the read.
4. Only then does it write the fake contents.

It writes only to a pipe it made itself, and never follows a link. A program that
reads over and over is made to wait, about two reads a second for each decoy.

This needs no administrator rights because the pipe belongs to you.

**An attacker can detect it.**

- `ls -l` shows a `p` and a size of zero. Any check of the file type shows it.
- A program that only reads ordinary files skips it. `grep -r` may do this, and so
  may some real malware. For those there are ordinary decoys, see below.
- A program that opens it in non-blocking mode can leave before it is identified.
  You get an alert that names nobody.
- Reads by another user or by root may not be identified. The client keeps looking
  for up to two seconds while anyone has the pipe open, then reports the read as
  "Unknown program".
- Deleting or moving a decoy is noticed within about a second, but not who did it.

If the client is killed, a small second process removes the decoys, because a
leftover pipe would hang whatever reads it. After a power cut they stay until the
client next starts.

## Ordinary files next to the pipes

Some malware skips pipes. So on macOS there are also six ordinary decoy files, such
as `~/.aws/credentials.old` and `~/.npmrc.old`. The client looks at them about once
a second. It keeps each file's last-read time older than its last change, because
then the system updates that time at the next read. No administrator rights needed.

They show **that** a decoy was read, never **who** read it:

- The incident says "Unknown program". The client never guesses a name, and never
  pauses anything for it.
- If another decoy is read within five minutes, by a named program or not, you get
  one combined alert.
- The program already has the fake contents by then.
- A read time that was put back raises an alert. Usually that moves the file's
  change time too. If a program puts back only the read time, macOS leaves the change
  time alone, so the client also asks macOS to tell it when a decoy's times are set.
  It can't say whether the file was read before that. A read time set to the present
  moment looks like a read, and is reported as one. A copy made by cloning (`cp -c`, `ditto`) reads nothing, but
  macOS marks the original, and the client looks for that mark.
- A deleted, replaced or changed file raises an alert.

**What they still can't see:**

- A program that first switches off read times for itself. macOS allows that, and
  it leaves no trace.
- A read that is hidden again in the instant (well under a hundredth of a second)
  in which the client is setting a decoy up again after another read.
- How often a file was read within the same second. That counts as one read.
- Someone reading a clone later. Only the cloning itself is seen.
- Anything on a disk that does not record reads, such as ExFAT. The client tests
  this when it starts, and shows those decoys as not watched.
- Project folders. They only get a pipe, because git and code editors read every
  ordinary file there, and somebody could commit the decoy by accident.

**What can set them off by mistake:** Quick Look, the `file` command, your own
searches, and any backup or antivirus program that reads your hidden files. The
files are marked to be left out of Time Machine. They are in hidden places, which
Spotlight left alone when this was tried.

## Windows works after the fact

**On Windows nothing is held back.** Decoys are ordinary files. A small Windows
service turns on Windows' own file auditing for those files. The installer sets it
up, which is why it asks for approval, once. The client starts the service and it
ends with the client. It only marks files that are named like our decoys. Windows records a read, and the client sees the record a moment later. By
then **the program already has the fake contents**.

Turning on file watching changes the system audit policy (File System and
Process Creation, success events). The previous setting is restored when the
client quits. If the service is killed, that happens at the next start or when
uninstalling. Only one person on a computer can have file watching at a time.
Without the installer, the client asks for approval at each start instead.

The uninstaller runs as administrator, and any program of yours can change the data
folder. So it does not trust what it finds there. It never follows a link or junction.
It deletes a decoy only at the places where the client puts one: our exact names in
that person's home folder, or `.env.backup` in a project folder, and only if the
contents are what we wrote. In the data folder it deletes only files the client makes,
by name. It checks and deletes each file through the same open file, so nothing can be
swapped in between. Everything else stays, and it says so.

## Programs it will not stop

You can stop a reported program with a button. The client refuses for system and
desktop processes, security software, terminals, code editors, Mac apps in
`/Applications`, itself and whatever started it. A match on name is enough, so a
hostile program that names itself `explorer` can't be stopped from here. It is still
reported. The full list is in `procs.go`.

## Other limits

- New connections are watched for one hour after a decoy read, and the incident
  says when that ends. A connection shorter than about a tenth of a second can be
  missed.
- UDP counts too. If the program fixed the other end, the alert names it. If it did
  not, the system only shows that the program opened a UDP
  port, so the alert says that and no more. Ports used to find devices nearby do not
  count, so a thief that sends from one of those without fixing the other end is not
  noticed. A program that sends one packet and closes the port at once can be missed.
- Connections inside your own computer do not count, because local AI tools and
  development servers make them all day. A thief that hands what it read to another
  program on your computer, which then sends it out, is not seen doing so.
- To see the other end, Windows is asked in a way Microsoft does not document. If a
  version of Windows does not offer it, every UDP port counts without saying where
  to, even one that only talks inside your computer.
- Name lookups that the system makes for a program are not seen.
- An AI agent's own connections are listed for information and never count
  against it. An agent sending secrets out by itself looks the same.
- On Windows, a connection opened in the last tenth of a second before the read
  can be mistaken for a new one.
- Repeated reads nobody can be named for are counted together, one incident a
  minute for each decoy. Notifications are limited too, and say how many were
  held back.
- After five incidents in a minute for one program and one decoy, further copies
  of it are watched but only counted, unless one shows a second sign.
- After each read on macOS a fresh pipe takes the decoy's place, and the old one
  goes to the client's own data folder in the same step. It is deleted there about
  two seconds later. If the decoy is on another disk, the old pipe stays beside it
  for those two seconds, where a file listing shows it. Whoever opens an old pipe
  is reported and gets an answer.
- If that exchange fails (a locked folder, a full disk, a filesystem that can't
  swap files), the read is still reported, and you get an alert that the decoy
  counts as not watched. The client keeps answering it as well as it can. "Try
  again" renews it.
- A decoy that was moved is reported as removed. The first read under its new name
  is reported too, but later ones are not, and may hang.
- It catches programs that go looking. A thief that goes straight to your real
  keys touches no decoy and is not seen.
- Malware running as you can kill the client, read its list of decoys, or rewrite
  the log with the client's own key. Only a checkpoint copied to another machine
  can prove a log was not rewritten.
- A backup or search tool that reads two decoys looks the same as a thief.

## Not tested yet

- **The two "unknown developer" warnings, clicked through by a person.**
- **The Intel version on a real Intel Mac.** It starts on Apple silicon under Rosetta.
- **The ordinary decoys with a real Time Machine backup, a copy made in Finder, or
  another company's antivirus program.**
- **A real Windows sign-out or shutdown.** The tests send the client the messages
  Windows sends. Nobody has actually signed out.
- **Notifications on a real desktop.** The live tests run with them switched off.
  Only the limit on how many are shown has a unit test.
- **The Windows helper's warning** when it can't read the Security log.

**Unexplained:** in one macOS test run, two innocent programs seemed to stand
still for a moment. The client had recorded an alert for one of them, not a pause.
It has not been seen since, but the cause was never found, so it is not counted as
fixed. It is one reason pausing is left out.

## Checking the log

    lurewall verify --log events.jsonl --pubkey public.key --anchors checkpoint.json

This is Lurewall's own command. `test-report.md` has its output.

## Tests

    go test .                                        # safe anywhere
    LWC_DISPOSABLE=yes go test -tags live -v ./e2e   # freezes programs

The live tests refuse to run without that variable. **Only run them on a machine
you can throw away.** The `vm-tests` workflow runs them on fresh GitHub-hosted
Linux, macOS and Windows virtual machines. Repeating the least reliable ones ten
times is a separate job that only runs when it is started by hand. It has read-only access and releases nothing.

## Building the packages

    packaging/mac.sh dist        # on a Mac: the .dmg, for Apple silicon and Intel
    packaging/windows.sh dist    # with NSIS, on Linux or Mac: the installer

`packaging/install_test.py` installs a finished package, opens it, has decoys read,
uninstalls it and looks for leftovers. Only run it on a machine you can throw away.
