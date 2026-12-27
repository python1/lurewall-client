# SPDX-License-Identifier: AGPL-3.0-only
# A thief for the tests: reads a file, then puts back only its last-read time, to
# the nanosecond. It leaves the last-change time alone. Fails if that did not work.
import ctypes, os, sys

path, mac = sys.argv[1], sys.platform == "darwin"


class Time(ctypes.Structure):
    _fields_ = [("s", ctypes.c_long), ("n", ctypes.c_long)]


before = os.stat(path)
open(path, "rb").read()
assert os.stat(path).st_atime_ns != before.st_atime_ns, "the read did not show"
back = (Time * 2)(Time(*divmod(before.st_atime_ns, 10**9)), Time(0, -2 if mac else (1 << 30) - 2))
libc = ctypes.CDLL(None, use_errno=True)
assert libc.utimensat(-2 if mac else -100, os.fsencode(path), back, 0) == 0, os.strerror(ctypes.get_errno())
after = os.stat(path)
assert (after.st_atime_ns, after.st_mtime_ns) == (before.st_atime_ns, before.st_mtime_ns), "not put back"
print("change time", "moved" if after.st_ctime_ns != before.st_ctime_ns else "did not move")
