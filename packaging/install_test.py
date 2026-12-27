# SPDX-License-Identifier: AGPL-3.0-only
"""Installs the finished package on a throwaway machine, the way a person would,
opens it, has a decoy read, uninstalls it, and looks for anything left behind.

    LWC_DISPOSABLE=yes python3 packaging/install_test.py <file.dmg | setup.exe>
"""
import faulthandler, json, os, pathlib, secrets, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

if os.environ.get("LWC_DISPOSABLE") != "yes":
    sys.exit("refusing to run: this installs and removes programs. Use a machine you can throw away.")
MAC = sys.platform == "darwin"
PACKAGE = str(pathlib.Path(sys.argv[1]).resolve())
HOME = pathlib.Path.home()
problems = []


def check(what, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + what + (f"  ({detail})" if detail and not ok else ""), flush=True)
    if not ok:
        problems.append(what)
    return ok


faulthandler.dump_traceback_later(600, exit=True)  # stuck: say where, and fail


def run(*a, timeout=90, **k):
    """The output goes through files. With pipes, a program that starts another one
    which stays open would keep this waiting for ever."""
    a = [str(x) for x in a]
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            code = subprocess.run(a, stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=timeout, **k).returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
            print("NOTE  gave up waiting for", a[0], flush=True)
        read = lambda f: (f.seek(0), f.read().decode(errors="replace").replace("\r\n", "\n"))[1]
        return subprocess.CompletedProcess(a, code, read(out), read(err))


def begin(command):
    subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait(f, seconds=40):
    end = time.time() + seconds
    while True:
        try:
            v = f()
        except (OSError, ValueError, KeyError):
            v = None
        if v or time.time() > end:
            return v
        time.sleep(0.3)


class Client:
    """Talks to the running client the way its window does."""

    def __init__(self, data):
        self.data = data

    def call(self, path, body=None):
        st = json.loads((self.data / "running.json").read_text())
        q = urllib.request.Request(f"http://127.0.0.1:{st['port']}{path}", None if body is None else json.dumps(body).encode(), {"X-LWC-Token": st["token"]})
        return json.load(urllib.request.urlopen(q, timeout=15))

    def state(self):
        return self.call("/api/state")

    def do(self, what, value=""):
        try:
            return self.call("/api/act", {"do": what, "id": "", "value": value})
        except urllib.error.HTTPError as e:
            return {"error": e.read().decode()}

    def incident(self, *names):
        return next((i for i in self.state()["incidents"] if i["name"] in names), None)

    def port(self):
        return json.loads((self.data / "running.json").read_text())["port"]


def watching(c, decoys):
    s = c.state()
    return len(s["decoys"]) == decoys and all(d["armed"] for d in s["decoys"]) and s


def places(home):
    """Every decoy, and every folder made for one, to compare before and after."""
    folders = [".aws", ".ssh", ".config", ".config/gh", ".kube"]
    names = [".aws/credentials", ".ssh/id_ed25519", ".env.production", ".config/gh/hosts.yml", ".npmrc", ".kube/config"]
    return {str(home / f) for f in folders if (home / f).exists()} | {str(p) for n in names for p in (home / n).parent.glob(pathlib.Path(n).name + "[._]*")}


def alert_only(c):
    check("pausing can't be switched on", "error" in c.do("mode", "protect") and c.state()["mode"] == "alert")
    check("the window offers no pausing", c.state()["pauseAllowed"] is False)


def no_switch(exe):
    b = pathlib.Path(exe).read_bytes()
    check("the program has no pausing code or test switch", b"LWC_PAUSE_TEST" not in b and b"pause_intent" not in b and b"decoy_read" in b)


# ---------------------------------------------------------------- Mac
def mac():
    app = pathlib.Path("/Applications/Lurewall Client.app")
    exe = app / "Contents/MacOS/lurewall-client"
    data = HOME / "Library/Application Support/Lurewall Client"
    agent = HOME / "Library/LaunchAgents/org.lurewall.client.plist"
    c = Client(data)
    mine = HOME / ".npmrc.old"  # a real file at the place of a decoy
    mine.write_text("my own file")
    before = places(HOME)
    procs = lambda: run("pgrep", "-f", "lurewall-client (serve|guard)").stdout.split()

    def install():
        disk = pathlib.Path("/Volumes/Lurewall Client")
        run("hdiutil", "attach", "-nobrowse", "-quiet", PACKAGE)
        ok = (disk / app.name).is_dir() and os.readlink(disk / "Applications") == "/Applications"
        run("ditto", disk / app.name, app)
        run("hdiutil", "detach", "-quiet", disk)
        return ok

    def nothing_left(how):
        ok = wait(lambda: not app.exists() and not data.exists() and not agent.exists() and not procs())
        check(f"{how}: app, settings, log and login item are gone, nothing runs", ok, f"{app.exists()} {data.exists()} {agent.exists()} {procs()}")
        check(f"{how}: no decoy is left", places(HOME) == before, str(places(HOME) ^ before))
        check(f"{how}: my own file is untouched", mine.read_text() == "my own file")
        left = [p for d in ("Preferences", "Caches", "Application Support", "LaunchAgents", "Logs", "Saved Application State") for p in (HOME / "Library" / d).glob("*urewall*")]
        check(f"{how}: nothing else in the Library folder", not left, str(left))

    check("the disk image shows the app and the Applications folder", install())
    check("the signature is whole", run("codesign", "--verify", "--deep", "--strict", app).returncode == 0)
    check("it is made for Apple silicon and Intel", set(run("lipo", "-archs", exe).stdout.split()) == {"arm64", "x86_64"})
    check("it has an icon", (app / "Contents/Resources/icon.icns").stat().st_size > 10000)
    no_switch(exe)
    intel = run("arch", "-x86_64", exe, "version")
    print("NOTE  Intel part under Rosetta:", intel.stdout.strip() or intel.stderr.strip())
    print("NOTE  Gatekeeper says:", run("spctl", "-a", "-vv", app).stderr.strip().replace("\n", "; "))

    run("launchctl", "setenv", "LWC_PAUSE_TEST", "1")  # it must not matter any more
    check("macOS opens the app", run("open", app).returncode == 0)
    s = wait(lambda: watching(c, 11))  # 12, less the one place that is taken
    check("first start: every decoy is set and watched", bool(s))
    if not s:
        print(run("ps", "ax").stdout[-6000:])
        return
    check("first start: its window opened", bool(wait(lambda: f"127.0.0.1:{c.port()}/" in run("ps", "axww", "-o", "command").stdout, 20)))
    alert_only(c)
    run("cat", HOME / ".npmrc.bak")
    check("a read of a pipe is caught and named", bool(wait(lambda: c.incident("cat", "bash", "zsh", "sh", "python3", "Python", "python3.14") or [i for i in c.state()["incidents"] if i["actor"]["pid"]])))
    print("NOTE  named:", [i["name"] for i in c.state()["incidents"]])
    run("cat", HOME / ".aws/credentials.old")
    check("a read of an ordinary file is caught", bool(wait(lambda: c.incident("Unknown program"))))
    check("both together raise the combined alert", bool(wait(lambda: c.incident("Several decoys were read"))))
    check("the signed log is in order", run(exe, "verify").returncode == 0)

    c.do("autostart", "on")
    check("start at login can be switched on", agent.exists() and run("plutil", "-lint", agent).returncode == 0)
    c.do("quit")
    check("quitting removes every decoy", bool(wait(lambda: places(HOME) == before and not procs())), str(places(HOME) ^ before))
    r = run("launchctl", "bootstrap", f"gui/{os.getuid()}", agent)  # what signing in does
    check("it starts by itself at login", bool(wait(lambda: watching(c, 11))), r.stderr)
    c.do("uninstall")
    nothing_left("Uninstall button")

    install()
    run("open", app)
    check("it installs and opens again", bool(wait(lambda: watching(c, 11))))
    c.do("autostart", "on")
    trash = HOME / ".Trash" / app.name
    try:
        os.rename(app, trash)
    except OSError as e:  # this machine may not let a script use the Trash
        print("NOTE  no access to the Trash, deleting the app instead:", e)
        shutil.rmtree(app)
    nothing_left("Dragged to the Trash")
    mine.unlink()


# ---------------------------------------------------------------- Windows
def windows():
    import winreg

    root = pathlib.Path(os.environ["ProgramFiles"]) / "Lurewall Client"
    exe = root / "lurewall-client.exe"
    link = pathlib.Path(os.environ["ProgramData"]) / "Microsoft/Windows/Start Menu/Programs/Lurewall Client.lnk"
    data = pathlib.Path(os.environ["APPDATA"]) / "Lurewall Client"
    unkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LurewallClient"
    runkey = r"Software\Microsoft\Windows\CurrentVersion\Run"
    c = Client(data)
    mine = HOME / ".npmrc.bak"
    mine.write_text("my own file")
    before = places(HOME)

    def value(at, key, name):
        try:
            with winreg.OpenKey(at, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                return winreg.QueryValueEx(k, name)[0]
        except OSError:
            return None

    def audit():
        return [run("auditpol", "/get", "/subcategory:" + g, "/r").stdout.strip().splitlines()[-1].split(",")[4]
                for g in ("{0CCE921D-69AE-11D9-BED3-505054503030}", "{0CCE922B-69AE-11D9-BED3-505054503030}")]

    def service():
        out = run("sc", "query", "LurewallClientWatch").stdout
        return next((w for w in ("RUNNING", "STOPPED", "START_PENDING", "STOP_PENDING") if w in out), None)

    policy = audit()
    print("NOTE  audit policy before:", policy)
    r = run(PACKAGE, "/S", timeout=180)
    check("the installer finishes without a problem", r.returncode == 0, str(r.returncode))
    check("Start menu entry", link.exists())
    check("listed under Installed apps", value(winreg.HKEY_LOCAL_MACHINE, unkey, "DisplayName") == "Lurewall Client")
    check("the file watching service is set up and idle", service() == "STOPPED", str(service()))
    no_switch(exe)

    os.environ["LWC_PAUSE_TEST"] = "1"  # it must not matter any more
    os.startfile(link)
    s = wait(lambda: watching(c, 5), 60)  # 6, less the one place that is taken
    check("opened from the Start menu: every decoy is watched, with no second approval", bool(s))
    if not s:
        print("NOTE  service:", service(), run("sc", "queryex", "LurewallClientWatch").stdout)
        try:
            x = c.state()
            print("NOTE ", x["sensor"], x["sensorNote"], [(d["path"], d["armed"]) for d in x["decoys"]])
        except OSError as e:
            print("NOTE  no answer:", e)
        print(run("powershell", "-NoProfile", "-Command", "Get-WinEvent -LogName System -MaxEvents 15 | Format-List TimeCreated,Message").stdout)
    window = lambda: f"127.0.0.1:{c.port()}/" in run("powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Process).CommandLine").stdout
    check("first start: its window opened", bool(wait(window, 30)))
    if s:
        alert_only(c)
        run("cmd", "/c", "type", HOME / ".aws" / "credentials.bak")
        check("a read is caught and named", bool(wait(lambda: [i for i in c.state()["incidents"] if i["actor"]["pid"]])))
        print("NOTE  named:", [i["name"] for i in c.state()["incidents"]])
        c.do("autostart", "on")
        login = value(winreg.HKEY_CURRENT_USER, runkey, "LurewallClient")
        check("start at login can be switched on", login == f'"{exe}" serve', str(login))
        c.do("quit")
        check("quitting removes every decoy", bool(wait(lambda: places(HOME) == before and not (data / "running.json").exists())), str(places(HOME) ^ before))
        check("quitting ends the service and puts the audit policy back", bool(wait(lambda: service() == "STOPPED" and audit() == policy, 60)), f"{service()} {audit()}")
        begin(login)  # what signing in does
        check("it starts by itself at login, with no approval", bool(wait(lambda: watching(c, 5), 60)))

    # A person without administrator rights, signed in beside the first one.
    who, secret = "lwc-plain", "Aa1!" + secrets.token_hex(5)  # "net user" asks a question above 14 letters
    r = run("net", "user", who, secret, "/add")
    check("(a second account could be made for the test)", r.returncode == 0, r.stderr)
    public = pathlib.Path(os.environ["PUBLIC"])
    script, note, said = public / "lwc-go.cmd", public / "lwc-who.txt", public / "lwc-said.txt"
    script.write_text("@echo off\r\n" + f"set USERPROFILE=%SystemDrive%\\Users\\{who}\r\nset APPDATA=%SystemDrive%\\Users\\{who}\\AppData\\Roaming\r\nset LWC_QUIET=1\r\n"
                      + f'whoami /groups > "{note}"\r\n"{exe}" serve > "{said}" 2>&1\r\n')
    c.do("quit")  # only one person at a time can have file watching
    wait(lambda: not (data / "running.json").exists() and service() == "STOPPED", 60)
    start = ("$p=ConvertTo-SecureString $env:LWC_PW -AsPlainText -Force; $c=New-Object System.Management.Automation.PSCredential($env:LWC_WHO,$p); "
             "Start-Process -FilePath $env:ComSpec -ArgumentList @('/c',$env:LWC_GO) -Credential $c -LoadUserProfile -WorkingDirectory $env:PUBLIC")
    ps = pathlib.Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0"
    r = run(ps / "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", start,
            env={**os.environ, "LWC_PW": secret, "LWC_WHO": who, "LWC_GO": str(script), "PSModulePath": str(ps / "Modules")})
    home2 = pathlib.Path(os.environ["SystemDrive"] + "\\Users") / who
    c2 = Client(home2 / "AppData/Roaming/Lurewall Client")
    ok = wait(lambda: watching(c2, 6), 90)
    groups = note.read_text(errors="replace") if note.exists() else ""
    check("someone without administrator rights can use it, with no approval", bool(ok) and "S-1-5-32-544" not in groups and "S-1-5-4" in groups, f"{r.returncode} {service()}")
    if not ok:
        print("NOTE  starting it said:", r.stdout, r.stderr)
        print("NOTE  the client said:", said.read_text(errors="replace") if said.exists() else "nothing, it never started")
        print("NOTE  groups:", groups)
        try:
            x = c2.state()
            print("NOTE ", x["sensor"], x["sensorNote"], [(d["path"], d["armed"]) for d in x["decoys"]])
        except (OSError, ValueError) as e:
            print("NOTE  no answer:", e)
    if ok:
        run("cmd", "/c", "type", home2 / ".kube" / "config.bak")
        check("their decoys work too", bool(wait(lambda: [i for i in c2.state()["incidents"] if i["actor"]["pid"]])))
    if s:
        begin(login)  # the first person is back as well, while the uninstaller runs
        wait(lambda: len(c.state()["decoys"]) == 5)

    run(root / "uninstall.exe", "/S", timeout=180)
    gone = wait(lambda: not root.exists() and not link.exists() and value(winreg.HKEY_LOCAL_MACHINE, unkey, "DisplayName") is None, 120)
    check("uninstalled: program, Start menu entry and list entry are gone", bool(gone), str(list(root.glob("*")) if root.exists() else ""))
    check("uninstalled: the service is gone", service() is None, str(service()))
    check("uninstalled: no decoy is left", places(HOME) == before, str(places(HOME) ^ before))
    check("uninstalled: the other person's decoys are gone too", not [p for p in places(home2) if p.endswith((".bak", "_backup", ".aws", ".kube"))], str(places(home2)))
    check("uninstalled: both people's settings and logs are gone", not data.exists() and not c2.data.exists())
    check("uninstalled: the login entry is gone", value(winreg.HKEY_CURRENT_USER, runkey, "LurewallClient") is None)
    check("uninstalled: the audit policy is as it was", audit() == policy, str(audit()))
    check("uninstalled: no registry key is left", value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Lurewall Client", "HadFileAudit") is None)
    check("uninstalled: nothing is running", "lurewall" not in run("tasklist").stdout.lower())
    check("uninstalled: my own file is untouched", mine.read_text() == "my own file")
    mine.unlink()

    # Somebody prepared the data folder, so that the uninstaller deletes other files.
    # It must not, and it must still remove the program.
    victim = pathlib.Path(os.environ["SystemDrive"] + "\\lwc-victim")
    victim.mkdir()
    files = {victim / n: "important" for n in ("config.json", "signing.key", "events.jsonl", "credentials.bak", "important.txt")}
    for f, text in files.items():
        f.write_text(text)
    crafted = json.dumps([{"path": str(f), "marks": ["important"], "dirs": [str(victim)]} for f in files])
    for how in ("a crafted list", "a junction as the data folder"):
        r = run(PACKAGE, "/S", timeout=180)
        check(f"{how}: it installs again", r.returncode == 0 and exe.exists(), str(r.returncode))
        if how == "a crafted list":
            data.mkdir()
            (data / "decoys.json").write_text(crafted)
        else:
            files[victim / "decoys.json"] = crafted
            (victim / "decoys.json").write_text(crafted)
            run("cmd", "/c", "mklink", "/J", data, victim)
            check(f"{how}: (the junction is there)", (data / "important.txt").exists())
        run(root / "uninstall.exe", "/S", timeout=180)
        check(f"{how}: the program and the service are gone", bool(wait(lambda: not root.exists() and service() is None, 120)))
        check(f"{how}: no other file was deleted", all(f.exists() and f.read_text() == t for f, t in files.items()), str(list(victim.glob("*"))))
        if how == "a crafted list":
            check(f"{how}: the data folder is gone", not data.exists())
    os.rmdir(data)  # only the junction
    shutil.rmtree(victim)


(mac if MAC else windows)()
faulthandler.cancel_dump_traceback_later()
print(f"\n{len(problems)} failed" if problems else "\nall passed")
sys.exit(1 if problems else 0)
