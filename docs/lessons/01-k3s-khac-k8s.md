# Bài 1 — K3s khác K8s ở đâu (góc nhìn security)

Chạy có hướng dẫn: `.\lab.ps1 lesson 1` (Windows) · `./lab.sh lesson 1` (Linux)

## 1. Mục tiêu

- Nhận diện một cụm K3s từ bên ngoài và bên trong.
- Chỉ ra khác biệt với K8s (kubeadm) làm thay đổi cách thu thập thông tin và audit.
- Lập được bảng kiểm kê thành phần của một node.

## 2. Lý thuyết: K3s khác K8s

K3s là bản phân phối Kubernetes đóng gói trong một binary. API giống nhau, nhưng **vị trí bằng chứng** khác hẳn.
Cột K8s dưới đây mô tả mặc định của kubeadm (lab không chạy cụm kubeadm để đối chiếu).

| Chủ đề | K8s (kubeadm) | K3s | Ý nghĩa security |
|---|---|---|---|
| Control plane | Static pod riêng lẻ | Goroutine trong `k3s-server` | Không thấy tiến trình `kube-apiserver` |
| Cấu hình | `/etc/kubernetes/manifests/*.yaml` | `/etc/rancher/k3s/config.yaml` + cờ dòng lệnh | Công cụ viết cho kubeadm báo sai |
| Tham số đang chạy | Đọc manifest / `ps` | Đọc **journal** | Mất log là mất bằng chứng |
| Chứng chỉ | `/etc/kubernetes/pki` | `/var/lib/rancher/k3s/server/tls` | Đường dẫn audit khác |
| Kubeconfig admin | `/etc/kubernetes/admin.conf` | `/etc/rancher/k3s/k3s.yaml` | |
| Datastore | etcd | **SQLite** (mặc định), etcd khi HA | Mục CIS về etcd không áp dụng cho SQLite |
| Token gia nhập | Bootstrap token, hết hạn (mặc định 24h) | **Server token** không hết hạn; agent token mặc định là cùng một token | Lộ token trên worker = lộ token control plane |
| CNI, Ingress, LB, Storage | Tự cài | Có sẵn: Flannel, Traefik, ServiceLB, local-path | Bề mặt tấn công bật sẵn |
| Triển khai tự động | – | Mọi YAML trong `server/manifests/` | Ghi được thư mục này = quyền cluster-admin |
| Cài chart | Helm client | Helm controller (CRD `HelmChart`) | Thêm một đường tạo tài nguyên đặc quyền |
| Cổng 6443 | API server | API server **và** supervisor (`/ping`, `/cacerts`, `/v1-k3s/*`) | Dễ bị nhận diện |
| API ẩn danh | kubeadm để bật | K3s mặc định **tắt** | |
| Nâng cấp | Từng thành phần qua kubeadm | Thay binary; thành phần đóng gói đi theo phiên bản K3s | Vá CVE bằng cách nâng K3s |

Tài liệu: <https://docs.k3s.io/architecture> · <https://docs.k3s.io/cli/token>

## 3. Hướng dẫn công cụ và lệnh

| Lệnh | Giải thích |
|---|---|
| `kc <cụm> ...` | `kubectl` với kubeconfig admin của cụm (hàm của lab) |
| `nssh <node> '<lệnh>'` | SSH vào node bằng tài khoản `auditor` (hàm của lab) |
| `curl -sk` | `-s` im lặng, `-k` không kiểm tra CA |
| `ss -lntup` | `-l` đang nghe, `-n` số, `-t/-u` TCP/UDP, `-p` kèm tiến trình |
| `journalctl -u k3s` | Log service `k3s` |
| `k3s certificate check` | Liệt kê chứng chỉ và hạn |
| `k3s crictl ps` | Container qua CRI, dùng được khi API hỏng |

## 4. Thực hành

Vào toolbox: `.\lab.ps1 toolbox` hoặc `./lab.sh toolbox`.

**Nhận diện từ ngoài** (không tài khoản, kể cả cụm đã hardening):

```bash
for ip in 172.30.50.21 172.30.50.31; do
  echo "$ip ping=$(curl -sk -m5 https://$ip:6443/ping) cacerts=$(http_code https://$ip:6443/cacerts) version=$(http_code https://$ip:6443/version)"
done
curl -sk https://172.30.50.21:6443/cacerts | openssl x509 -noout -subject
```

```text
172.30.50.21 ping=pong cacerts=200 version=401
172.30.50.31 ping=pong cacerts=200 version=401
subject=CN = k3s-server-ca@1797909747
```

**Bên trong node:**

```bash
nssh default-server 'ls /etc/kubernetes/manifests 2>&1 || true'
nssh default-server 'ps -eo pid,comm,args | grep -E "k3s|containerd|kube-" | grep -vE "grep|shim" | cut -c1-90'
nssh default-server 'sudo ss -lntup'
nssh default-server 'sudo ls -l /var/lib/rancher/k3s/server /var/lib/rancher/k3s/server/manifests'
```

**Token:**

```bash
nssh default-server 'sudo ls -l /var/lib/rancher/k3s/server/ | grep token'
```

```text
agent-token -> /var/lib/rancher/k3s/server/token
node-token  -> /var/lib/rancher/k3s/server/token
-rw------- 1 root root  token
```

**Tham số control plane và thành phần đóng gói:**

```bash
nssh default-server 'sudo journalctl -u k3s | grep "Running kube-apiserver" | tail -1' | tr ' ' '\n' | grep -E 'anonymous|authorization|admission|profiling'
kc default get helmcharts -A
kc default -n kube-system get deploy,ds
```

## 5. Luyện tập

**Câu hỏi**

1. Một công cụ audit báo "không tìm thấy kube-apiserver nên đạt" trên K3s. Sai ở đâu?
2. `stat` trên `node-token` báo quyền `777`. Có phải lỗ hổng không?
3. `/ping` trả `pong` trên cụm hardened. Có cần xử lý không? Bằng cách nào?
4. Kẻ tấn công ghi được một file vào `server/manifests/`. Hậu quả?
5. File nào cho toàn quyền cụm, quyền file nên là bao nhiêu?

**Yêu cầu thực hiện**

1. Lập bảng kiểm kê cụm `default`: thành phần, phiên bản, node, cổng, file cấu hình, lệnh làm bằng chứng.
2. Liệt kê cổng đang nghe trên `default-agent` và so với server.

Đáp án: [../dap-an/01.md](../dap-an/01.md)
