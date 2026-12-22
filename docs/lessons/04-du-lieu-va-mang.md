# Bài 4 — Dữ liệu và mạng kiểu K3s

Chạy có hướng dẫn: `.\lab.ps1 lesson 4` · `./lab.sh lesson 4`

## 1. Mục tiêu

- Đánh giá datastore, mã hoá Secret, audit log, backup.
- Đánh giá các thành phần mạng đóng gói sẵn: Flannel, kube-router, ServiceLB, Traefik.
- Kiểm chứng chính sách bằng **hành vi**.

## 2. Lý thuyết: K3s khác K8s

**Dữ liệu**

| | K8s | K3s |
|---|---|---|
| Datastore | etcd (chứng chỉ client) | SQLite file (`server/db/state.db`) qua lớp kine; etcd nhúng khi `cluster-init` |
| Đọc dữ liệu khi có root | cần `etcdctl` + chứng chỉ | SQLite: chỉ cần đọc file |
| Backup | `etcdctl snapshot` | `k3s etcd-snapshot` (etcd); SQLite: sao file + token |
| Bật mã hoá Secret | tự viết `EncryptionConfiguration` | `secrets-encryption: true`, `k3s secrets-encrypt` |

`base64` không phải mã hoá. Mã hoá at-rest bảo vệ file database/backup bị lộ, **không** bảo vệ khi kẻ tấn công đã là root trên server.

**Mạng**

| | K8s | K3s | Lưu ý security |
|---|---|---|---|
| CNI | tự chọn | Flannel VXLAN 8472/UDP | VXLAN không mã hoá, không xác thực |
| NetworkPolicy | tuỳ CNI | kube-router nhúng | `disable-network-policy: true` → policy tạo được nhưng vô tác dụng |
| LoadBalancer | cloud/MetalLB | ServiceLB | mở hostPort trên mọi node |
| Ingress | tự cài | Traefik | bật sẵn 80/443 |

## 3. Hướng dẫn công cụ và lệnh

| Lệnh | Giải thích |
|---|---|
| `k3s secrets-encrypt status` | trạng thái mã hoá |
| `k3s etcd-snapshot save --name X` / `ls` | tạo, liệt kê snapshot |
| `jq 'select(.verb=="delete")'` | lọc audit log (JSON từng dòng) |
| `testssl.sh -p -s ip:port` | `-p` giao thức, `-s` nhóm cipher, `-S` chứng chỉ |

Trường audit log quan trọng: `user.username`, `verb`, `objectRef`, `responseStatus.code`, `sourceIPs`, `userAgent`
(do client tự khai, giả được). Mức ghi: `None` < `Metadata` < `Request` < `RequestResponse`.

## 4. Thực hành

### Dữ liệu

```bash
for c in default hardened; do echo "== $c"; nssh $c-server "sudo ls /var/lib/rancher/k3s/server/db"; done
nssh default-server 'sudo k3s secrets-encrypt status'
nssh hardened-server 'sudo k3s secrets-encrypt status 2>/dev/null'
```

```bash
# [thay-doi-cum] tạo Secret thử, tìm trong file datastore, rồi xoá
for c in default hardened; do
  kc $c -n default create secret generic demo --from-literal=pw=GiaTriBiMat123 >/dev/null; sleep 3
  n=$(nssh $c-server "sudo sh -c 'cat /var/lib/rancher/k3s/server/db/state.db* /var/lib/rancher/k3s/server/db/etcd/member/wal/*.wal /var/lib/rancher/k3s/server/db/etcd/member/snap/db 2>/dev/null | grep -a -c GiaTriBiMat123'")
  echo "$c: số dòng chứa plaintext = $n"
  kc $c -n default delete secret demo >/dev/null
done
```

`default` ≥ 1, `hardened` = 0.

```bash
nssh hardened-server 'sudo cat /var/lib/rancher/k3s/server/logs/audit.log' | jq -r 'select(.verb=="delete") | [.requestReceivedTimestamp, .user.username, .objectRef.resource, .objectRef.name, .sourceIPs[0]] | @tsv' 2>/dev/null | tail -5
# [thay-doi-cum] tạo một snapshot
nssh hardened-server 'sudo k3s etcd-snapshot save --name bai4 2>&1 | grep -i saved | tail -1; sudo k3s etcd-snapshot ls 2>/dev/null'
```

Khôi phục (API dừng khoảng 1 phút, chỉ làm trên lab, phải tắt HA trước):

```text
docker exec -it hardened-server bash
SNAP=$(ls -t /var/lib/rancher/k3s/server/db/snapshots/bai4* | head -1)
systemctl stop k3s
k3s server --cluster-reset --cluster-reset-restore-path="$SNAP"
systemctl start k3s
```

Dòng log `level=error ... membership has been reset, restart without --cluster-reset flag now` là **bình thường**.

### Mạng

```bash
nssh default-server 'sudo ss -lnu | grep 8472'
for c in weak default hardened; do echo "== $c"; kc $c get netpol -A --no-headers 2>/dev/null | awk '{print $1"/"$2}'; done
kc default -n kube-system get ds,svc | grep -E "svclb|traefik"
```

```bash
# [thay-doi-cum] pod tạm thử đi tới shop/web, tự xoá sau đó
for c in default hardened; do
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
done
```

```text
default: REACHED
hardened: wget: can't connect to remote host (10.x.x.x): Connection refused
BLOCKED
```

```bash
for ip in 172.30.50.21 172.30.50.31; do echo "== $ip"; testssl.sh --quiet --color 0 -p -s $ip:10250 | grep -E "TLS|CBC|AEAD"; done
```

`default` còn bộ mã CBC (`offered`), `hardened` không (nhờ `tls-cipher-suites`).

## 5. Luyện tập

**Câu hỏi**

1. Bật `secrets-encryption` trên cụm đang chạy thì Secret cũ đã được mã hoá chưa?
2. Audit mức `RequestResponse` cho `secrets` gây hại gì?
3. Sao lưu cụm K3s cần những gì ngoài file database?
4. Cụm `weak` thêm NetworkPolicy thì có được bảo vệ không?
5. testssl báo `self signed CA in chain` ở :6443. Có phải lỗ hổng?

**Yêu cầu thực hiện**

1. Diễn tập: tạo ConfigMap, snapshot, xoá, khôi phục; ghi thời gian khôi phục.
2. Viết NetworkPolicy cho `shop` của `default`: chặn hết, chỉ Traefik vào `web`, cho DNS; chứng minh bằng pod thử.
3. CTF: `H3`, `H4`.

Đáp án: [../dap-an/04.md](../dap-an/04.md)
