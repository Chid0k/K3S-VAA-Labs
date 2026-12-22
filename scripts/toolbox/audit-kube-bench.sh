#!/bin/bash
# Chạy kube-bench (CIS) trên mọi node đang chạy, qua SSH. Kết quả: /reports/<thời-gian>/kube-bench/
# Cách dùng: audit-kube-bench.sh [node ...]
. /lab/lib.sh
OUT=$(report_dir kube-bench)
NODES=${*:-$(running_nodes)}
printf '%-18s %5s %5s %5s %5s  %s\n' NODE PASS FAIL WARN INFO "CÁC MỤC FAIL" | tee "$OUT/summary.txt"
for n in $NODES; do
  # server: toàn bộ (master, etcd, controlplane, node, policies); agent: chỉ node
  case $n in *-agent) T="--targets node" ;; *) T="" ;; esac
  base="sudo kube-bench run --config-dir /etc/kube-bench/cfg --benchmark $BENCH $T"
  nssh "$n" "$base --json 2>/dev/null" > "$OUT/$n.json"
  nssh "$n" "$base 2>/dev/null"        > "$OUT/$n.txt"
  if ! jq -e .Totals "$OUT/$n.json" >/dev/null 2>&1; then
    echo "$n: kube-bench lỗi, xem $OUT/$n.json" | tee -a "$OUT/summary.txt"; continue
  fi
  jq -r --arg n "$n" '[$n, .Totals.total_pass, .Totals.total_fail, .Totals.total_warn, .Totals.total_info,
      ([.Controls[].tests[].results[]|select(.status=="FAIL").test_number]|join(","))]|@tsv' "$OUT/$n.json" |
  awk -F'\t' '{printf "%-18s %5s %5s %5s %5s  %s\n",$1,$2,$3,$4,$5,$6}' | tee -a "$OUT/summary.txt"
done
echo "Báo cáo chi tiết: $OUT"
