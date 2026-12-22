#!/bin/bash
# Kiểm tra toàn bộ lab: (A) hạ tầng chạy đúng, (B) mỗi cụm có đúng "tư thế bảo mật" đã thiết kế.
# Chỉ kiểm tra các cụm đang chạy. Exit code = 0 khi không có FAIL.
. /lab/lib.sh
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  [FAIL] %s   -> nhận được: %s\n' "$1" "${2:-}"; }
eq()   { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "'$2' (mong đợi '$3')"; fi; }
has()  { if grep -qE -- "$3" <<<"$2"; then ok "$1"; else bad "$1" "$(head -c 300 <<<"$2")"; fi; }
le()   { if [ -n "$2" ] && [ "$2" -le "$3" ] 2>/dev/null; then ok "$1 ($2 <= $3)"; else bad "$1" "'$2' (mong đợi <= $3)"; fi; }
ge()   { if [ -n "$2" ] && [ "$2" -ge "$3" ] 2>/dev/null; then ok "$1 ($2 >= $3)"; else bad "$1" "'$2' (mong đợi >= $3)"; fi; }
sect() { printf '\n=== %s ===\n' "$1"; }

sect "Công cụ trong toolbox"
for t in kubectl nmap trivy kubescape kube-linter polaris testssl.sh jq ssh; do
  if command -v $t >/dev/null; then ok "có $t"; else bad "có $t" "không tìm thấy"; fi
done

sect "Dịch vụ dùng chung"
eq "registry mirror trả lời /v2/" "$(http_code http://172.30.50.5:5000/v2/)" 200

FOUND=0
for c in $CLUSTERS; do
  node_up "$c-server" || continue
  FOUND=$((FOUND+1))
  sect "[$c] Node: SSH, systemd, dịch vụ k3s, công cụ audit"
  for n in $c-server $c-agent; do
    eq "$n: SSH credentialed (auditor) + sudo" "$(nssh $n 'sudo -n id -u')" 0
    eq "$n: systemd ở trạng thái running" "$(nssh $n 'systemctl is-system-running')" running
    svc=k3s; [[ $n == *-agent ]] && svc=k3s-agent
    eq "$n: service $svc active" "$(nssh $n "systemctl is-active $svc")" active
    has "$n: có kube-bench + lynis" "$(nssh $n 'kube-bench version; lynis show version')" 'v?0\.17'
  done

  sect "[$c] Kubernetes: node, workload"
  if ! cluster_up "$c"; then bad "có kubeconfig /kube/internal/$c.yaml" "chạy: .\\lab.ps1 kubeconfig"; continue; fi
  kc $c wait --for=condition=Ready node --all --timeout=300s >/dev/null 2>&1
  eq "2 node Ready trở lên" "$(kc $c get nodes --no-headers | awk '$2=="Ready"' | wc -l | awk '{print ($1>=2)?"yes":$1}')" yes
  # chờ helm job cài traefik xong rồi mới chờ deployment
  kc $c -n kube-system wait --for=condition=Complete job --all --timeout=300s >/dev/null 2>&1
  if kc $c wait --for=condition=Available deploy --all -A --timeout=300s >/dev/null 2>&1; then ok "mọi Deployment Available"
  else bad "mọi Deployment Available" "$(kc $c get deploy -A --no-headers | awk '{split($3,a,"/"); if(a[1]!=a[2]) print $1"/"$2" "$3}')"; fi
  has "CoreDNS, Traefik, metrics-server, local-path đều có" "$(kc $c -n kube-system get deploy -o name | sort | tr '\n' ' ')" 'coredns.*local-path.*metrics-server.*traefik'

  sect "[$c] Chức năng: DNS, mạng liên node, lưu trữ, NetworkPolicy"
  dnsnode=$(kc $c -n kube-system get pod -l k8s-app=kube-dns -o jsonpath='{.items[0].spec.nodeName}')
  other=$c-agent; [ "$dnsnode" = "$c-agent" ] && other=$c-server
  kc $c delete pod lab-test --ignore-not-found --wait=true >/dev/null 2>&1
  kc $c delete pvc lab-test --ignore-not-found --wait=true >/dev/null 2>&1
  sed "s/__NODE__/$other/" <<'YAML' | kc $c apply -f - >/dev/null 2>&1
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: lab-test, namespace: default}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 32Mi}}}
---
apiVersion: v1
kind: Pod
metadata: {name: lab-test, namespace: default}
spec:
  nodeSelector: {kubernetes.io/hostname: __NODE__}
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: t
      image: busybox:1.37
      command:
        - sh
        - -c
        - |
          sleep 8
          nslookup kubernetes.default.svc.cluster.local >/dev/null 2>&1 && echo DNS_OK || echo DNS_FAIL
          echo x > /data/f && echo STORAGE_OK || echo STORAGE_FAIL
          wget -qO /dev/null -T 5 http://web.shop.svc.cluster.local && echo WEB_REACHED || echo WEB_BLOCKED
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: d, mountPath: /data}]
  volumes: [{name: d, persistentVolumeClaim: {claimName: lab-test}}]
YAML
  kc $c wait --for=jsonpath='{.status.phase}'=Succeeded pod/lab-test --timeout=180s >/dev/null 2>&1
  out=$(kc $c logs lab-test 2>&1)
  has "pod trên $other phân giải DNS qua node khác ($dnsnode)" "$out" 'DNS_OK'
  has "PVC local-path ghi được" "$out" 'STORAGE_OK'
  if [ $c = hardened ]; then has "NetworkPolicy CHẶN default -> shop/web" "$out" 'WEB_BLOCKED'
  else has "không có NetworkPolicy: default -> shop/web thông" "$out" 'WEB_REACHED'; fi
  kc $c delete pod/lab-test pvc/lab-test --wait=false >/dev/null 2>&1

  ip=${NODE_IP[$c-server]}
  case $c in
    weak) eq "NodePort 30081 trả về web" "$(http_code http://$ip:30081/)" 200 ;;
    *)    eq "Ingress (Traefik) shop.$c.lab" "$(http_code -H "Host: shop.$c.lab" http://$ip/)" 200 ;;
  esac

  sect "[$c] Tư thế bảo mật (đúng như thiết kế)"
  anon=$(http_code https://$ip:6443/api/v1/secrets)
  k1=$(http_code https://$ip:10250/pods); k2=$(http_code https://${NODE_IP[$c-agent]}:10250/pods)
  ro=$(http_code http://${NODE_IP[$c-agent]}:10255/pods)
  priv=$(kc $c -n default run priv-test --image=busybox:1.37 --privileged --dry-run=server 2>&1)
  sshd=$(nssh $c-server 'sudo sshd -T' | grep -E '^(permitrootlogin|passwordauthentication) ' | sort | tr '\n' ' ')
  if [ $c = weak ]; then
    eq "API: ẩn danh đọc được Secret (lỗi cố ý)" "$anon" 200
    eq "kubelet server: ẩn danh gọi được /pods (lỗi cố ý)" "$k1" 200
    eq "kubelet agent: ẩn danh gọi được /pods (lỗi cố ý)" "$k2" 200
    eq "cổng 10255 mở trên agent dù không cấu hình (CVE-2025-46599)" "$ro" 200
    has "pod privileged được chấp nhận" "$priv" 'created'
    has "sshd cho root + mật khẩu" "$sshd" 'passwordauthentication yes permitrootlogin yes'
  else
    eq "API: ẩn danh bị từ chối" "$anon" 401
    eq "kubelet server: ẩn danh bị từ chối" "$k1" 401
    eq "kubelet agent: ẩn danh bị từ chối" "$k2" 401
    eq "cổng 10255 đóng" "$ro" 000
  fi
  if [ $c = default ]; then has "pod privileged được chấp nhận (chưa bật PSA)" "$priv" 'created'; fi
  if [ $c = hardened ]; then
    has "PSA restricted từ chối pod privileged" "$priv" 'violates PodSecurity'
    has "sshd: chỉ khoá, cấm root" "$sshd" 'passwordauthentication no permitrootlogin no'
    has "secrets-encryption Enabled" "$(nssh $c-server 'sudo k3s secrets-encrypt status')" 'Encryption Status: Enabled'
    ge "audit log có dữ liệu (dòng)" "$(nssh $c-server 'sudo cat /var/lib/rancher/k3s/server/logs/audit.log | wc -l' | tail -1)" 10
    E='sudo etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/var/lib/rancher/k3s/server/tls/etcd/server-ca.crt --cert=/var/lib/rancher/k3s/server/tls/etcd/client.crt --key=/var/lib/rancher/k3s/server/tls/etcd/client.key'
    has "embedded etcd healthy" "$(nssh $c-server "$E endpoint health")" 'is healthy'
  fi

  sect "[$c] Secret khi lưu trên đĩa (tìm chuỗi canary trong datastore)"
  canary="CANARY$RANDOM$RANDOM$RANDOM"
  kc $c -n default delete secret lab-canary --ignore-not-found >/dev/null 2>&1
  kc $c -n default create secret generic lab-canary --from-literal=v=$canary >/dev/null 2>&1
  sleep 3
  hits=$(nssh $c-server "sudo sh -c 'cat /var/lib/rancher/k3s/server/db/state.db* /var/lib/rancher/k3s/server/db/etcd/member/snap/db /var/lib/rancher/k3s/server/db/etcd/member/wal/*.wal 2>/dev/null | grep -a -c $canary'" | tail -1)
  if [ $c = hardened ]; then
    eq "datastore KHÔNG chứa plaintext" "$hits" 0
    # bằng chứng dương (tránh PASS giả do không đọc được file)
    E='sudo etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/var/lib/rancher/k3s/server/tls/etcd/server-ca.crt --cert=/var/lib/rancher/k3s/server/tls/etcd/client.crt --key=/var/lib/rancher/k3s/server/tls/etcd/client.key'
    has "bản ghi trong etcd được mã hoá (k8s:enc:aescbc)" "$(nssh $c-server "$E get /registry/secrets/default/lab-canary | head -c 200 | tr -cd '[:print:]'")" 'k8s:enc:aescbc'
  else ge "datastore chứa plaintext (chưa mã hoá)" "$hits" 1; fi
  kc $c -n default delete secret lab-canary >/dev/null 2>&1

  sect "[$c] CIS benchmark (kube-bench $BENCH)"
  for n in $c-server $c-agent; do
    T=""; [[ $n == *-agent ]] && T="--targets node"
    f=$(nssh $n "sudo kube-bench run --config-dir /etc/kube-bench/cfg --benchmark $BENCH $T --json 2>/dev/null" | jq -r '.Totals.total_fail' 2>/dev/null)
    case $c in
      weak)     if [[ $n == *-server ]]; then ge "$n số mục FAIL" "$f" 15; else ge "$n số mục FAIL" "$f" 3; fi ;;
      default)  le "$n số mục FAIL" "$f" 5 ;;
      hardened) le "$n số mục FAIL" "$f" 0 ;;
    esac
  done
done

if node_up hardened-server2; then
  sect "HA: 3 control-plane + load balancer"
  E='sudo etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/var/lib/rancher/k3s/server/tls/etcd/server-ca.crt --cert=/var/lib/rancher/k3s/server/tls/etcd/client.crt --key=/var/lib/rancher/k3s/server/tls/etcd/client.key'
  eq "etcd có 3 member started" "$(nssh hardened-server "$E member list" | grep -c ', started,')" 3
  eq "cả 3 endpoint etcd healthy" "$(nssh hardened-server "$E endpoint health --cluster" | grep -c 'is healthy')" 3
  eq "API qua load balancer trả 401 cho ẩn danh" "$(http_code https://172.30.50.30:6443/readyz)" 401
  for n in hardened-server2 hardened-server3; do
    eq "$n số mục kube-bench FAIL" "$(nssh $n "sudo kube-bench run --config-dir /etc/kube-bench/cfg --benchmark $BENCH --json 2>/dev/null" | jq -r .Totals.total_fail)" 0
  done
fi

sect "TỔNG KẾT"
echo "PASS=$PASS  FAIL=$FAIL  (số cụm được kiểm tra: $FOUND)"
[ $FOUND -gt 0 ] && [ $FAIL -eq 0 ]
