#!/usr/bin/env python3
"""Tóm tắt file .nessus (Nessus: Export > Nessus). Dùng được cho báo cáo quét thật lẫn file mẫu.
  read-nessus.py report.nessus                  tổng quan + phát hiện Medium trở lên + compliance
  read-nessus.py report.nessus --count Critical  chỉ in số lượng theo mức
  read-nessus.py report.nessus --csv out.csv"""
import sys, csv, collections
import xml.etree.ElementTree as ET

SEV = ["Info", "Low", "Medium", "High", "Critical"]
CM = "{http://www.nessus.org/cm}"
args = sys.argv[1:]
if not args:
    sys.exit(__doc__)
root = ET.parse(args[0]).getroot()   # file do chính bạn export; không mở file .nessus từ nguồn lạ

rows, comp, creds = [], [], {}
for host in root.iter("ReportHost"):
    h = host.get("name")
    tags = {t.get("name"): (t.text or "") for t in host.iter("tag")}
    creds[h] = tags.get("Credentialed_Scan", "?")
    for it in host.findall("ReportItem"):
        result = it.findtext(CM + "compliance-result")
        if result:
            comp.append((h, result, it.findtext(CM + "compliance-check-name", ""), it.findtext(CM + "compliance-actual-value", "")))
            continue
        rows.append({"host": h, "severity": SEV[int(it.get("severity", 0))], "port": it.get("port"),
                     "plugin": it.get("pluginID"), "name": it.get("pluginName"),
                     "cvss3": it.findtext("cvss3_base_score", ""), "vpr": it.findtext("vpr_score", ""),
                     "output": " ".join((it.findtext("plugin_output") or "").split())[:100],
                     "solution": " ".join((it.findtext("solution") or "").split())[:100]})

if "--count" in args:
    want = args[args.index("--count") + 1]
    print(sum(r["severity"] == want for r in rows))
    sys.exit()
if "--csv" in args:
    with open(args[args.index("--csv") + 1], "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
    sys.exit()

print(f"{'HOST':<18}{'CRED':<7}" + "".join(f"{s:<10}" for s in reversed(SEV)))
for h in creds:
    c = collections.Counter(r["severity"] for r in rows if r["host"] == h)
    print(f"{h:<18}{creds[h]:<7}" + "".join(f"{c[s]:<10}" for s in reversed(SEV)))
print("\nPhát hiện Medium trở lên (ưu tiên từ trên xuống):")
for r in sorted(rows, key=lambda r: (-SEV.index(r["severity"]), -float(r["cvss3"] or 0))):
    if SEV.index(r["severity"]) >= 2:
        print(f"  {r['severity']:<9}{r['cvss3']:<5}{r['host']}:{r['port']:<6} [{r['plugin']}] {r['name']}")
        print(f"      bằng chứng: {r['output']}\n      khắc phục : {r['solution']}")
if comp:
    print("\nCompliance:", dict(collections.Counter(x[1] for x in comp)))
    for h, res, name, actual in comp:
        if res != "PASSED":
            print(f"  {res:<8}{h}  {name}  (thực tế: {actual.strip()[:60]})")
