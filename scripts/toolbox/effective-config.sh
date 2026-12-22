#!/bin/bash
# Kiểm tra cấu hình ĐANG CÓ HIỆU LỰC (configz) và thử truy cập thật (probe).
# Bổ khuyết cho kube-bench: công cụ đọc log tham số có thể PASS/FAIL sai (xem bài 3).
. /lab/lib.sh
OUT=$(report_dir effective)
{
printf '%-18s %-6s %-12s %-7s %-12s %-11s\n' NODE ANON AUTHZ RO-PORT "10250/pods" "10255/pods"
for n in $(running_nodes); do
  c=$(cluster_of "$n"); cluster_up "$c" || continue
  cfg=$(kc "$c" get --raw "/api/v1/nodes/$n/proxy/configz" 2>/dev/null)
  read -r anon authz ro < <(echo "$cfg" | jq -r '.kubeletconfig | "\(.authentication.anonymous.enabled) \(.authorization.mode) \(.readOnlyPort // 0)"' 2>/dev/null)
  printf '%-18s %-6s %-12s %-7s %-12s %-11s\n' "$n" "${anon:-?}" "${authz:-?}" "${ro:-?}" \
    "$(http_code "https://${NODE_IP[$n]}:10250/pods")" "$(http_code "http://${NODE_IP[$n]}:10255/pods")"
done
echo
printf '%-10s %-18s %-18s\n' CLUSTER "anon-list-secrets" "anon-list-nodes"
for c in $CLUSTERS; do
  node_up "$c-server" || continue
  ip=${NODE_IP[$c-server]}
  printf '%-10s %-18s %-18s\n' "$c" "$(http_code https://$ip:6443/api/v1/secrets)" "$(http_code https://$ip:6443/api/v1/nodes)"
done
echo
echo "200 = truy cập được KHÔNG cần xác thực; 401/403 = bị chặn; 000 = cổng đóng"
} | tee "$OUT/effective-config.txt"
