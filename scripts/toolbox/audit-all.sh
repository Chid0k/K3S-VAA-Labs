#!/bin/bash
# Chạy toàn bộ bộ đánh giá vào cùng một thư mục báo cáo
export REPORT_TS=$(date +%Y%m%d-%H%M%S)
for s in scan-network effective-config audit-kube-bench audit-rbac scan-host scan-tls scan-manifests scan-kubescape scan-trivy; do
  echo; echo "=============================== $s"
  bash "/lab/$s.sh" || echo "!! $s lỗi"
done
echo; echo "Tất cả báo cáo: reports/$REPORT_TS/"
