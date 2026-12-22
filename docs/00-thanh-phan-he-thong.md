# Thành phần của một hệ thống K3s trong doanh nghiệp

K3s chỉ là phần lõi. Một hệ thống chạy thật cần thêm nhiều lớp xung quanh, và **mỗi lớp là một đối tượng phải đánh giá**.
Tài liệu này liệt kê đủ các lớp, ghi rõ lớp nào **có trong lab** và lớp nào chỉ mô tả.

## 1. Sơ đồ tổng thể

```
 Người dùng ──> DNS / CDN / WAF ──> Load Balancer ──> Ingress (TLS) ──> Service ──> Pod
                                                                                     │
 Dev ──> Git ──> CI (build, scan, ký image) ──> Registry ──> GitOps CD ──────────────┘
                                                                                     │
 Admin ──> VPN/Bastion ──> LB :6443 ──> Control plane x3 (+etcd) ──> Worker x N ─────┘
                                                                                     │
 Quan sát: Metrics · Logs · Audit · Alert · SIEM        Bảo vệ dữ liệu: Backup · DR ─┘
```

## 2. Lõi K3s (đóng gói trong một binary)

| Thành phần | Chức năng | Cổng | Rủi ro chính | Trong lab |
|---|---|---|---|---|
| kube-apiserver | Cửa vào duy nhất của cụm | 6443/TCP | Ẩn danh, RBAC lỏng, lộ ra Internet | Có |
| Datastore: SQLite (kine) | Lưu trạng thái, 1 server | file | Secret plaintext, mất là mất cụm | `weak`, `default` |
| Datastore: embedded etcd | HA, cần số server lẻ (3, 5) | 2379, 2380 | Truy cập etcd = toàn quyền | `hardened` |
| Datastore ngoài (PostgreSQL/MySQL) | Tách dữ liệu khỏi node | 5432/3306 | Mật khẩu kết nối, thiếu TLS | Mô tả |
| kube-scheduler | Chọn node cho pod | 10259 | Profiling, bind 0.0.0.0 | Có |
| kube-controller-manager | Vòng điều khiển | 10257 | Profiling, bind 0.0.0.0 | Có |
| cloud-controller-manager (nhúng) | Gán địa chỉ node | 10258 | Thấp | Có |
| kubelet | Chạy pod trên từng node | 10250, 10248 (local), 10255 | **Ẩn danh = chiếm node** | Có |
| kube-proxy | Định tuyến Service | 10249, 10256 | Lộ metrics | Có |
| containerd + runc | Chạy container | socket | Lộ socket = root; CVE runc | Có |
| Flannel (CNI) | Mạng pod (VXLAN/WireGuard) | 8472/UDP | VXLAN không mã hoá | Có |
| Network policy controller (kube-router) | Thực thi NetworkPolicy | – | Bị tắt là mạng phẳng | Tắt ở `weak` |
| CoreDNS | DNS nội bộ | 53 | DNS spoofing, lộ tên service | Có |
| Traefik | Ingress controller | 80, 443 | Dashboard lộ, TLS yếu, CVE | Có |
| ServiceLB (klipper-lb) | LoadBalancer đơn giản | hostPort | Mở cổng ngoài ý muốn | Có |
| local-path-provisioner | PersistentVolume trên đĩa node | – | hostPath, không nhân bản | Có |
| metrics-server | Số liệu CPU/RAM cho HPA | 10250 | TLS không kiểm tra | Có |
| Helm controller | Cài chart qua CRD | – | SA quyền cluster-admin | Có |

> Khác biệt quan trọng so với Kubernetes "chuẩn": K3s **không có** static pod hay file `/etc/kubernetes/manifests`.
> Mọi thành phần control plane chạy trong một tiến trình `k3s server`. Công cụ audit viết cho kubeadm sẽ báo sai
> nếu không dùng profile dành cho K3s.

## 3. Hạ tầng bên dưới

| Thành phần | Doanh nghiệp thường dùng | Cần đánh giá gì | Trong lab |
|---|---|---|---|
| Máy chủ / VM | Ubuntu, RHEL, SLES | CIS OS benchmark, vá lỗi, SSH, tài khoản | Container Ubuntu 24.04 + systemd |
| Mạng | VLAN, firewall, security group | Chỉ mở cổng cần thiết | Mạng Docker `172.30.50.0/24` |
| Load balancer cho API | HAProxy + keepalived, kube-vip, LB đám mây | Health check, giới hạn nguồn | HAProxy (tuỳ chọn `-HA`) |
| Truy cập quản trị | VPN, bastion, PAM | MFA, ghi phiên | WireGuard (tuỳ chọn) |
| NTP, DNS doanh nghiệp | chrony, AD DNS | Lệch giờ làm hỏng chứng chỉ, log | Mô tả |

## 4. Nền tảng (platform) cần có khi vận hành thật

| Nhóm | Công cụ phổ biến | Vì sao cần | Trong lab |
|---|---|---|---|
| Image registry | Harbor, Nexus, ECR/ACR | Kiểm soát nguồn image, quét CVE, ký | `registry:3` pull-through (không auth: đây là một phát hiện) |
| CI/CD + GitOps | GitLab CI, GitHub Actions, Argo CD, Flux | Triển khai lặp lại được, có review | Mô tả; có bước quét manifest |
| Quản lý chứng chỉ | cert-manager | TLS tự gia hạn | Mô tả |
| Quản lý bí mật | Vault, External Secrets, Sealed Secrets | Không để secret trong Git | Mã hoá at-rest ở `hardened` |
| Danh tính | OIDC (Keycloak, Entra ID) | Không chia sẻ kubeconfig admin | Mô tả |
| Policy / Admission | Pod Security Admission, Kyverno, Gatekeeper | Chặn cấu hình xấu khi tạo | PSA ở `hardened`; Kyverno (bài 5) |
| Runtime security | Falco, Tetragon | Phát hiện hành vi bất thường | Falco (chỉ giới thiệu ở bài 6) |
| Lưu trữ | Longhorn, Rook-Ceph, CSI của SAN | Nhân bản, snapshot | local-path |
| Backup / DR | etcd snapshot, Velero | Khôi phục được | etcd snapshot ở `hardened` |
| Giám sát | Prometheus, Grafana, Alertmanager | Biết trước khi người dùng báo | metrics-server |
| Log | Fluent Bit, Loki, Elasticsearch | Điều tra sự cố | journald + audit log |
| SIEM | Splunk, Wazuh, Sentinel | Tương quan cảnh báo | Mô tả |
| Đánh giá tuân thủ | Nessus, kube-bench, Kubescape, Trivy, Lynis | Bằng chứng audit định kỳ | **Trọng tâm của lab** |

## 5. Quy trình (không phải công cụ nhưng auditor sẽ hỏi)

| Quy trình | Bằng chứng auditor thường yêu cầu |
|---|---|
| Quản lý tài sản | Danh sách cụm, node, phiên bản, chủ sở hữu |
| Vá lỗi | SLA theo mức độ (ví dụ Critical 7 ngày), lịch nâng cấp K3s |
| Quản lý thay đổi | Lịch sử Git, phê duyệt triển khai |
| Phân quyền | Rà soát RBAC định kỳ, thu hồi khi nghỉ việc |
| Sao lưu | Kết quả **diễn tập khôi phục**, không chỉ file backup |
| Ứng cứu sự cố | Runbook, audit log lưu đủ thời hạn |
| Ngoại lệ rủi ro | Mỗi mục FAIL chấp nhận được phải có lý do, người duyệt, hạn xem lại |

## 6. Kích thước tham khảo

| Quy mô | Control plane | Datastore | Ghi chú |
|---|---|---|---|
| Dev / edge | 1 server | SQLite | Không HA |
| Production nhỏ | 3 server | embedded etcd | LB hoặc VIP trước :6443 |
| Production lớn | 3–5 server riêng + worker pool | etcd trên SSD hoặc DB ngoài | Taint server, không chạy ứng dụng |

Yêu cầu phần cứng cụ thể thay đổi theo phiên bản: xem <https://docs.k3s.io/installation/requirements>.
