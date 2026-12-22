#!/bin/bash
# Trivy: (1) CVE của image đang chạy, (2) lỗi cấu hình workload trong cụm
# Cách dùng: scan-trivy.sh [weak|default|hardened]
. /lab/lib.sh
OUT=$(report_dir trivy)
for c in ${*:-$CLUSTERS}; do
  cluster_up "$c" || continue
  echo "################ CỤM: $c"
  imgs=$(kc "$c" get pods -A -o json | jq -r '.items[]|select(.metadata.namespace=="shop" or .metadata.namespace=="ops")|.spec.containers[].image' | sort -u)
  for i in $imgs; do
    f="$OUT/$c-$(echo "$i" | tr '/:' '__').json"
    trivy image --quiet --scanners vuln --severity HIGH,CRITICAL --format json -o "$f" "$i" || continue
    printf '  %-45s HIGH=%-4s CRITICAL=%s\n' "$i" \
      "$(jq '[.Results[]?.Vulnerabilities[]?|select(.Severity=="HIGH")]|length' "$f")" \
      "$(jq '[.Results[]?.Vulnerabilities[]?|select(.Severity=="CRITICAL")]|length' "$f")"
  done
  trivy k8s --kubeconfig "/kube/internal/$c.yaml" --quiet --scanners misconfig --include-namespaces shop,ops \
        --disable-node-collector --report summary --timeout 10m 2>&1 | tee "$OUT/$c-misconfig.txt"
done
echo "Báo cáo: $OUT"
