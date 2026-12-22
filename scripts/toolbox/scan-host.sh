#!/bin/bash
# Audit hệ điều hành node bằng Lynis (bổ sung cho Nessus Linux compliance)
. /lab/lib.sh
OUT=$(report_dir lynis)
for n in ${*:-$(running_nodes)}; do
  nssh "$n" "sudo lynis audit system --quick --no-colors >/tmp/lynis.txt 2>&1; sudo cat /var/log/lynis-report.dat" > "$OUT/$n.dat"
  nssh "$n" "cat /tmp/lynis.txt" > "$OUT/$n.txt"
  idx=$(sed -n 's/^hardening_index=//p' "$OUT/$n.dat")
  printf '%-18s hardening_index=%-4s warnings=%-3s suggestions=%s\n' "$n" "${idx:-?}" \
    "$(grep -c '^warning\[\]' "$OUT/$n.dat")" "$(grep -c '^suggestion\[\]' "$OUT/$n.dat")" | tee -a "$OUT/summary.txt"
done
echo "Báo cáo: $OUT"
