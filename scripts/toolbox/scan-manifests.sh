#!/bin/bash
# Quét manifest TRƯỚC khi triển khai (shift-left): kube-linter, Polaris, Trivy config
. /lab/lib.sh
OUT=$(report_dir manifests)
for c in $CLUSTERS; do
  d=/profiles/$c/manifests
  kube-linter lint "$d" >"$OUT/$c-kube-linter.txt" 2>&1
  polaris audit --audit-path "$d" --format json >"$OUT/$c-polaris.json" 2>/dev/null
  trivy config --quiet --severity HIGH,CRITICAL --format json -o "$OUT/$c-trivy-config.json" "$d" >/dev/null 2>&1
  printf '%-10s kube-linter=%-3s polaris-danger=%-3s trivy-high/crit=%s\n' "$c" \
    "$(grep -c '(check:' "$OUT/$c-kube-linter.txt")" \
    "$(jq '[..|objects|select(.Success==false and .Severity=="danger")]|length' "$OUT/$c-polaris.json")" \
    "$(jq '[.Results[]?.Misconfigurations[]?]|length' "$OUT/$c-trivy-config.json")" | tee -a "$OUT/summary.txt"
done
echo "Báo cáo: $OUT"
