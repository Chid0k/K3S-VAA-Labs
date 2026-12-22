#!/usr/bin/env python3
"""Chạy thử từng CMD_EXEC trong file .audit trên các node qua SSH (sudo) và áp regex `expect`.
Mục đích: kiểm chứng lệnh + regex TRƯỚC khi nạp vào Nessus. Đây không phải engine của Nessus."""
import re, subprocess, sys, shlex, socket

AUDIT = sys.argv[1] if len(sys.argv) > 1 else "/nessus/k3s-cis-lab.audit"
NODES = {"weak-server": "172.30.50.11", "weak-agent": "172.30.50.12",
         "default-server": "172.30.50.21", "default-agent": "172.30.50.22",
         "hardened-server": "172.30.50.31", "hardened-agent": "172.30.50.32"}

def up(ip):
    try:
        socket.create_connection((ip, 22), 2).close(); return True
    except OSError:
        return False

items = []
for block in re.findall(r"<custom_item>(.*?)</custom_item>", open(AUDIT, encoding="utf-8").read(), re.S):
    f = dict(re.findall(r'^\s*(\w+)\s*:\s*"?(.*?)"?\s*$', block, re.M))
    items.append(f)

live = {n: ip for n, ip in NODES.items() if up(ip)}
if not live:
    sys.exit("Không có node nào đang chạy")
print(f"{'MỤC':<52}" + "".join(f"{n.replace('default','def').replace('hardened','hard'):<13}" for n in live))
totals = {n: 0 for n in live}
errors = 0
for it in items:
    row = f"{it['description'][:50]:<52}"
    for n, ip in live.items():
        remote = "sudo sh -c " + shlex.quote(it["cmd"])
        p = subprocess.run(["ssh", "-n", "-i", "/root/.ssh/lab_key", "-o", "StrictHostKeyChecking=no",
                            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "BatchMode=yes",
                            f"auditor@{ip}", remote], capture_output=True, text=True, timeout=60)
        if p.returncode == 255 or not p.stdout.strip():
            res = "ERROR"; errors += 1
        elif re.search(it["expect"], p.stdout, re.M):
            res = "PASSED"
        else:
            res = "FAILED"; totals[n] += 1
        row += f"{res:<13}"
    print(row)
print(f"{'Tổng FAILED':<52}" + "".join(f"{totals[n]:<13}" for n in live))
sys.exit(1 if errors else 0)
