#!/bin/bash
# NEED: weak default hardened
. /lab/guide.sh
title "Bài 4 - Dữ liệu và mạng kiểu K3s"
need weak default hardened
goal "SQLite và etcd, mã hoá Secret, audit log, backup" "Flannel, kube-router, ServiceLB, Traefik, TLS"
info "PHẦN A - Dữ liệu"
step "Datastore mỗi cụm" 'for c in default hardened; do echo "== $c"; nssh $c-server "sudo ls /var/lib/rancher/k3s/server/db"; done'
step "Trạng thái mã hoá Secret" "nssh default-server 'sudo k3s secrets-encrypt status'; nssh hardened-server 'sudo k3s secrets-encrypt status 2>/dev/null'"
canary() {
  local c n
  for c in default hardened; do
    kc $c -n default delete secret demo --ignore-not-found >/dev/null
    kc $c -n default create secret generic demo --from-literal=pw=GiaTriBiMat123 >/dev/null; sleep 3
    n=$(nssh $c-server "sudo sh -c 'cat /var/lib/rancher/k3s/server/db/state.db* /var/lib/rancher/k3s/server/db/etcd/member/wal/*.wal /var/lib/rancher/k3s/server/db/etcd/member/snap/db 2>/dev/null | grep -a -c GiaTriBiMat123'")
    echo "$c: số dòng chứa plaintext = $n"
    kc $c -n default delete secret demo >/dev/null
  done
}
step "Tìm giá trị Secret thử trong datastore (tạo rồi xoá)" 'canary'
step "Các thao tác xoá gần nhất trong audit log" "nssh hardened-server 'sudo cat /var/lib/rancher/k3s/server/logs/audit.log' | jq -r 'select(.verb==\"delete\") | [.requestReceivedTimestamp, .user.username, .objectRef.resource, .objectRef.name, .sourceIPs[0]] | @tsv' 2>/dev/null | tail -5"
step "Tạo snapshot etcd (công cụ có sẵn trong k3s)" "nssh hardened-server 'sudo k3s etcd-snapshot save --name bai4 2>&1 | grep -i saved | tail -1; sudo k3s etcd-snapshot ls 2>/dev/null'"
info "PHẦN B - Mạng"
step "Flannel VXLAN nghe UDP 8472" "nssh default-server 'sudo ss -lnu | grep 8472'"
step "NetworkPolicy đang có ở mỗi cụm" 'for c in weak default hardened; do echo "== $c"; kc $c get netpol -A --no-headers 2>/dev/null | awk "{print \$1\"/\"\$2}"; done'
np() {
  local c=$1
  kc $c delete pod np-probe --ignore-not-found >/dev/null
  cat <<'YAML' | kc $c apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: np-probe, namespace: default}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: c
      image: busybox:1.37
      command: [sh, -c, "sleep 8; wget -qO /dev/null -T 5 http://web.shop.svc.cluster.local && echo REACHED || echo BLOCKED"]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
YAML
  kc $c wait --for=jsonpath='{.status.phase}'=Succeeded pod/np-probe --timeout=120s >/dev/null
  echo "$c: $(kc $c logs np-probe)"; kc $c delete pod np-probe >/dev/null
}
step "Thử đi từ namespace default tới shop/web" 'np default; np hardened'
step "ServiceLB mở cổng 80/443 trên mọi node cho Traefik" 'kc default -n kube-system get ds,svc | grep -E "svclb|traefik"'
step "TLS kubelet: default và hardened" 'for ip in 172.30.50.21 172.30.50.31; do echo "== $ip"; testssl.sh --quiet --color 0 -p -s $ip:10250 | grep -E "TLS|CBC|AEAD"; done'
practice "Diễn tập khôi phục snapshot" "Viết NetworkPolicy cho shop cụm default" "CTF: H3 H4"
finish 04
