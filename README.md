# Lurewall Client 0.1.0 beta

Lurewall Client puts **fake passwords and keys** on your computer, in the places
thieves and rogue AI agents look first. No honest program needs them. When something
reads one, you get an alert that says, where possible, which program it was.

It **only alerts**. It never stops, blocks or deletes anything by itself.

This is a beta. It was tested on fresh virtual machines, not yet on many real
computers. Created by Paul Charydczak. License: AGPL-3.0-only.

## Download

- **Mac:** [Lurewall-Client-0.1.0-beta.dmg](https://github.com/python1/lurewall-client/releases/download/v0.1.0-beta/Lurewall-Client-0.1.0-beta.dmg)
- **Windows:** [Lurewall-Client-0.1.0-beta-setup.exe](https://github.com/python1/lurewall-client/releases/download/v0.1.0-beta/Lurewall-Client-0.1.0-beta-setup.exe)
- **Checksums:** [SHA256SUMS.txt](https://github.com/python1/lurewall-client/releases/download/v0.1.0-beta/SHA256SUMS.txt)

More about this version is on the [release page](https://github.com/python1/lurewall-client/releases/tag/v0.1.0-beta).

## Install on a Mac

Needs macOS 12 or later, on Apple silicon or Intel.

1. Open `Lurewall-Client-0.1.0-beta.dmg` and drag **Lurewall Client** onto
   **Applications**.
2. Open it from Applications. The first time, macOS says it can't check the app,
   because it is not registered with Apple. Click **Done**.
3. Open **System Settings > Privacy & Security**, scroll down, and click **Open
   Anyway** next to Lurewall Client. You only do this once.

## Install on Windows

Needs 64-bit Windows 10 or 11.

1. Open `Lurewall-Client-0.1.0-beta-setup.exe`.
2. Windows may say "Windows protected your PC", because the maker is not registered
   with Microsoft. Click **More info**, then **Run anyway**.
3. Windows asks for administrator approval. This is the only time.
4. Leave "Open Lurewall Client" ticked at the end. Later, open it from the Start menu.

Only get past these warnings if the file came from someone you trust.

## Using it

Its window opens in your browser. Close it whenever you like: the client keeps
watching until you click **Quit**. Open the app again to see the window.

- **Run a safe test** shows you what an alert looks like.
- **Start when I log in** is off until you switch it on.
- An alert is a reason to look, not proof. A backup or search program can set one off.

## What it catches

- A program that reads a fake password or key, usually with its name.
- A program that reads two of them, or connects to the internet after reading one.
- On a Mac, also programs that skip the main decoys and only read ordinary files, and
  most tricks to hide that. Those alerts can't say which program it was.
- Someone deleting, replacing or changing a decoy.

## What it can't do

- It does not stop a thief. By the time you get the alert, the program is still running.
- It does not see a thief that goes straight to your real files and touches no decoy.
- It is not an antivirus program. Keep the one you have.
- Malware running under your account can shut it down.
- It is off until you open it, unless you switch on starting at login.
- On Windows, only one person at a time can use it on the same computer.

## Remove it

- **Mac:** click **Uninstall** in its window. That removes the app, every fake file,
  the settings and the log. Dragging the app to the Trash while it is running does the
  same after a few seconds. If it was not running, open it and use the button.
- **Windows:** open **Settings > Apps > Installed apps**, find Lurewall Client, and
  choose **Uninstall**. If something in the way is not clearly ours, it is left alone
  and you are told.

Want to keep the log? Copy it first. The folder is `~/Library/Application
Support/Lurewall Client` on a Mac and `%APPDATA%\Lurewall Client` on Windows.

## More

[How it works and what it can miss](docs/how-it-works.md) and
[test results](docs/test-report.md).
