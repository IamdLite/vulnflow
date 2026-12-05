"""Checks the isolation the sandbox claims. Prints one line per check, exits 0 if all hold."""
import os
import socket
import sys

checks = {}
try:
    socket.create_connection(("1.1.1.1", 53), timeout=3).close()
    checks["network_blocked"] = False
except OSError:
    checks["network_blocked"] = True
try:
    socket.getaddrinfo("pypi.org", 443)
    checks["dns_blocked"] = False
except OSError:
    checks["dns_blocked"] = True
try:
    open("/usr/vulnflow_write_test", "w").close()
    checks["root_fs_read_only"] = False
except OSError:
    checks["root_fs_read_only"] = True
checks["non_root_user"] = os.getuid() != 0
with open("/proc/self/status") as fh:
    cap_eff = next(l.split()[1] for l in fh if l.startswith("CapEff"))
checks["no_capabilities"] = int(cap_eff, 16) == 0
with open("/proc/self/status") as fh:
    nnp = next((l.split()[1] for l in fh if l.startswith("NoNewPrivs")), "0")
checks["no_new_privileges"] = nnp == "1"
for k, v in checks.items():
    print(f"SELFTEST {k} {'ok' if v else 'FAIL'}")
sys.exit(0 if all(checks.values()) else 1)
