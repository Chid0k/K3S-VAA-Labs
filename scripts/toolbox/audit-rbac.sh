#!/bin/bash
# Kiểm kê RBAC và workload rủi ro (CIS mục 5 - phần kube-bench để "Manual").
# Cách dùng: audit-rbac.sh [weak|default|hardened]
. /lab/lib.sh
OUT=$(report_dir rbac)
for c in ${*:-$CLUSTERS}; do
  cluster_up "$c" || continue
  {
    echo "################ CỤM: $c"
    echo "--- [5.1.1] Chủ thể được gán cluster-admin"
    kc "$c" get clusterrolebindings -o json | jq -r '.items[]|select(.roleRef.name=="cluster-admin")
      |"\(.metadata.name): " + ([.subjects[]?|"\(.kind)/\(.namespace // "-")/\(.name)"]|join(", "))'
    echo "--- Quyền cấp cho người dùng ẩn danh / chưa xác thực"
    kc "$c" get clusterrolebindings,rolebindings -A -o json | jq -r '.items[]
      |select([.subjects[]?.name]|any(.=="system:anonymous" or .=="system:unauthenticated"))
      |"\(.kind) \(.metadata.name) -> \(.roleRef.name)"'
    echo "--- [5.2] Pod đặc quyền / hostPID / hostNetwork / hostPath (ngoài kube-system)"
    kc "$c" get pods -A -o json | jq -r '.items[]|select(.metadata.namespace!="kube-system")
      |{p:"\(.metadata.namespace)/\(.metadata.name)",
        f:[ (if any(.spec.containers[]; .securityContext.privileged==true) then "privileged" else empty end),
            (if .spec.hostPID then "hostPID" else empty end),
            (if .spec.hostNetwork then "hostNetwork" else empty end),
            (.spec.volumes[]?|select(.hostPath)|"hostPath:\(.hostPath.path)"),
            (if any(.spec.containers[]; .resources.limits==null) then "no-limits" else empty end),
            (if (.spec.securityContext.runAsNonRoot // false)|not then "may-run-as-root" else empty end)]}
      |select(.f|length>0)|"\(.p): \(.f|join(" "))"'
    echo "--- [5.4.1] Biến môi trường giống mật khẩu viết thẳng trong manifest"
    kc "$c" get pods -A -o json | jq -r '.items[]|"\(.metadata.namespace)/\(.metadata.name)" as $p
      |.spec.containers[].env[]?|select((.name|test("PASS|SECRET|TOKEN|KEY";"i")) and .value!=null)|"\($p): \(.name)"'
    echo "--- [5.3.2] Namespace không có NetworkPolicy"
    with=$(kc "$c" get netpol -A -o json | jq -r '.items[].metadata.namespace' | sort -u)
    kc "$c" get ns -o name | cut -d/ -f2 | while read -r ns; do grep -qx "$ns" <<<"$with" || echo "  $ns"; done
    echo "--- [5.2.x] Nhãn Pod Security Admission của namespace"
    kc "$c" get ns -o json | jq -r '.items[]|"  \(.metadata.name): \(.metadata.labels["pod-security.kubernetes.io/enforce"] // "(theo mặc định cụm)")"'
    echo "--- [5.1.3] ServiceAccount ops/shop có thể làm gì"
    kc "$c" get sa -A --no-headers 2>/dev/null | awk '$1=="ops"||$1=="shop"{print $1, $2}' | while read -r ns sa; do
      printf '  %s/%s  list-secrets-toan-cum=%s\n' "$ns" "$sa" "$(kc "$c" auth can-i list secrets -A --as=system:serviceaccount:$ns:$sa 2>/dev/null)"
    done
  } | tee "$OUT/$c.txt"
done
