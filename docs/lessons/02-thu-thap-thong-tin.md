# Bài 2 — Thu thập thông tin cụm: unauth, auth API, auth host

Chạy có hướng dẫn: `.\lab.ps1 lesson 2` · `./lab.sh lesson 2`

## 1. Mục tiêu

- Biết thông tin nào lấy được ở mức truy cập nào, bằng tay hay bằng script.
- Trình bày bằng chứng dạng lệnh + output.
- Kiểm kê được RBAC và workload rủi ro.

## 2. Lý thuyết: K3s khác K8s khi thu thập

| Nguồn thông tin | K8s | K3s |
|---|---|---|
| Nhận diện từ ngoài | `/version` (nếu ẩn danh) | thêm `/ping`, `/cacerts`, tên CA `k3s-server-ca` |
| Cổng đặc trưng | 6443, 2379, 10250, 10257, 10259 | thêm 8472/UDP, 80/443 do ServiceLB mở trên **mọi node** |
| Cấu hình trên host | manifests, `/var/lib/kubelet/config.yaml` | `config.yaml`, `agent/etc/kubelet.conf.d/`, journal |
| Liệt kê container khi API hỏng | `crictl` | `k3s crictl` |

Ba mức truy cập:

| Mức | Có gì trong tay | Ai dùng |
|---|---|---|
| **Unauth** (hộp đen) | Chỉ thấy mạng | Kiểm tra bề mặt tấn công |
| **Auth-API** (hộp xám) | Kubeconfig / token | Auditor được cấp quyền đọc |
| **Auth-Host** (hộp trắng) | SSH + sudo | Audit CIS, Nessus credentialed |

Ma trận thu thập:

| Nhóm thông tin | Unauth | Auth-API | Auth-Host | Tự động / thủ công |
|---|---|---|---|---|
| Cổng, dịch vụ | ✔ nmap | một phần | ✔ `ss` | Tự động |
| Loại cụm, phiên bản | nhận diện K3s; phiên bản chỉ khi ẩn danh bật | ✔ | ✔ | Tự động |
| Chứng chỉ TLS | ✔ | – | ✔ | Tự động |
| Node, workload, image | chỉ khi cấu hình sai | ✔ | ✔ | Tự động |
| RBAC | – | ✔ | ✔ | Thu tự động, **đánh giá thủ công** |
| Secret | chỉ khi cấu hình sai | tuỳ quyền | ✔ datastore | Thủ công, cần phép rõ ràng |
| Tham số kubelet/apiserver | – | ✔ `configz` (quyền `nodes/proxy`) | ✔ journal | Tự động |
| Quyền file, tài khoản OS | – | – | ✔ | Tự động |
| Chủ sở hữu, độ nhạy dữ liệu | – | một phần (label) | – | **Thủ công** |
| Quy trình backup, vá lỗi, ứng cứu | – | – | – | **Thủ công** |

RBAC = Subject + Role/ClusterRole nối bằng Binding; quyền chỉ cộng dồn. Cần soi: `cluster-admin`, `secrets get/list` toàn cụm,
`pods/exec`, `bind`/`escalate`/`impersonate`, `nodes/proxy`. RBAC giống K8s; khác ở chỗ K3s cài sẵn SA `helm-traefik`
được gán `cluster-admin`.

## 3. Hướng dẫn công cụ và lệnh

| Lệnh | Giải thích |
|---|---|
| `nmap -Pn -sT --open -p <ports> <ip>` | không ping trước; TCP connect; chỉ cổng mở |
| `nmap -sV` | nhận dạng phiên bản dịch vụ |
| `curl -sk -o /dev/null -w '%{http_code}'` | chỉ lấy mã HTTP (`http_code` trong lab) |
| `openssl s_client -connect ip:port </dev/null \| openssl x509 -noout -subject` | đọc chứng chỉ |
| `kubectl auth can-i --list` | tôi được làm gì |
| `kubectl auth can-i <verb> <res> --as=<subject>` | hỏi quyền của chủ thể khác |
| `bash /lab/collect-info.sh <cụm> [unauth\|api\|host\|all]` | thu thập tự động, `KCFG=` để dùng quyền thấp |
| `bash /lab/audit-rbac.sh <cụm>` | kiểm kê RBAC và pod rủi ro |

## 4. Thực hành

**A. Unauth**

```bash
nmap -Pn -sT --open -p 22,80,443,6443,10249,10250,10255,10257,10259,30000-30500 172.30.50.11
for ip in 172.30.50.11 172.30.50.21 172.30.50.31; do
  echo "$ip api=$(http_code https://$ip:6443/version) kubelet=$(http_code https://$ip:10250/pods) ro=$(http_code http://$ip:10255/pods)"
done
openssl s_client -connect 172.30.50.21:6443 </dev/null 2>/dev/null | openssl x509 -noout -issuer -enddate -ext subjectAltName
```

```text
172.30.50.11 api=200 kubelet=200 ro=200     <- trả dữ liệu không cần xác thực
172.30.50.21 api=401 kubelet=401 ro=000     <- yêu cầu xác thực / cổng đóng
172.30.50.31 api=401 kubelet=401 ro=000
```

**B. Auth-API bằng quyền tối thiểu** (chạy `ctf setup` trước để có kubeconfig này; đọc được tài nguyên, không đọc Secret):

```bash
A="--kubeconfig /reports/ctf/auditor-default.yaml"
kubectl $A auth whoami
kubectl $A auth can-i --list
kubectl $A auth can-i get secrets -n kube-system || true
kubectl $A get ns --show-labels
kubectl $A get pods -A -o json | jq -r '.items[].spec.containers[].image' | sort | uniq -c
kubectl $A get svc,ingress,netpol -A
```

RBAC (cần quyền rộng hơn):

```bash
bash /lab/audit-rbac.sh weak
kc weak auth can-i --list --as=system:serviceaccount:ops:ops-agent | head -8
```

**C. Auth-Host**

```bash
nssh weak-server 'sudo find /var/lib/rancher/k3s/server/cred -type f -printf "%m %u %p\n"'
nssh weak-server 'getent passwd | grep -E "sh$"; getent group sudo'
```

```text
644 root /var/lib/rancher/k3s/server/cred/admin.kubeconfig   <- phải là 600
```

**D. Tự động hoá**

```bash
bash /lab/collect-info.sh weak unauth
bash /lab/collect-info.sh default host
KCFG=/reports/ctf/auditor-default.yaml bash /lab/collect-info.sh default api
```

Kết quả ở `reports/<thời-gian>/inventory/<cụm>/`; mỗi file ghi cả lệnh (dòng `$`) và output.

## 5. Luyện tập

**Câu hỏi**

1. Mã `401` khác `000` thế nào? Ghi vào báo cáo ra sao?
2. Nêu 3 loại thông tin không công cụ nào thu thập tự động được.
3. Vì sao auditor không nên nhận kubeconfig admin?
4. `nmap` báo `sun-sr-https` ở cổng 6443. Có đúng không?
5. `audit-rbac.sh` liệt kê biến `AUTH_PASS_CREDENTIALS` ở pod helm. Có phải lộ mật khẩu không?

**Yêu cầu thực hiện**

1. Thu thập đủ 3 mức trên cụm `weak`, lập bảng: thông tin, mức truy cập, lệnh, độ nhạy.
2. So sánh kết quả unauth giữa 3 cụm và giải thích bằng cấu hình.
3. CTF: `U1`–`U4`, `Q5`, `A1`, `A2`, `H1`, `H2` — xem [../ctf.md](../ctf.md).

Đáp án: [../dap-an/02.md](../dap-an/02.md)
