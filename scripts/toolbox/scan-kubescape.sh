#!/bin/bash
# Kubescape: chấm điểm theo khung NSA-CISA, MITRE ATT&CK
# Cách dùng: scan-kubescape.sh [framework] (mặc định nsa,mitre)
. /lab/lib.sh
OUT=$(report_dir kubescape)
FW=${1:-nsa,mitre}
for c in $CLUSTERS; do
  cluster_up "$c" || continue
  kubescape scan framework "$FW" --kubeconfig "/kube/internal/$c.yaml" --exclude-namespaces kube-system \
     --format json --output "$OUT/$c.json" >"$OUT/$c.log" 2>&1
  printf '%-10s compliance-score=%s%%  failed-controls=%s\n' "$c" \
    "$(jq '.summaryDetails.complianceScore|floor' "$OUT/$c.json" 2>/dev/null)" \
    "$(jq '[.summaryDetails.controls[]|select(.status=="failed")]|length' "$OUT/$c.json" 2>/dev/null)" | tee -a "$OUT/summary.txt"
done
echo "Báo cáo: $OUT"
