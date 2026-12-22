# Kiến trúc lab

## 1. Ba cụm, ba "tư thế bảo mật"

| | `weak` | `default` | `hardened` |
|---|---|---|---|
| Mục đích | Tập phát hiện lỗi | Đường cơ sở | Đích cần đạt |
| K3s | **v1.32.3+k3s1** (cũ, dính CVE-2025-46599) | v1.36.8+k3s1 | v1.36.8+k3s1 |
| Datastore | SQLite | SQLite | embedded etcd |
| API ẩn danh | Bật + được RBAC cho đọc Secret | Tắt | Tắt |
| Kubelet | ẩn danh + `AlwaysAllow` + 10255 | mặc định | mặc định + siết thêm |
| NetworkPolicy | Bị vô hiệu | Không có chính sách | default-deny |
| Pod Security | Không | Không | `restricted` |
| Secret at-rest | Plaintext | Plaintext | AES-CBC |
| Audit log | Không | Không | Có |
| SSH | root + mật khẩu, cipher cũ | mặc định Ubuntu | chỉ khoá, cấm root |
| Workload | privileged, hostPath `/`, SA cluster-admin | nginx không securityContext | non-root, read-only FS |

## 2. Địa chỉ và cổng

| Container | IP trong lab | Publish ra máy chủ (chỉ 127.0.0.1) |
|---|---|---|
| lab-vpn (tuỳ chọn) | 172.30.50.2 | 51820/udp |
| lab-registry | 172.30.50.5:5000 | – |
| lab-toolbox | 172.30.50.9 | – |
| weak-server / weak-agent | .11 / .12 | API 16443; SSH 2211 / 2212 |
| default-server / default-agent | .21 / .22 | API 26443; SSH 2221 / 2222 |
| lab-apiserver-lb (HA) | 172.30.50.30 | API 46443 |
| hardened-server / hardened-agent | .31 / .32 | API 36443; SSH 2231 / 2232 |
| hardened-server2 / 3 (HA) | .33 / .34 | – |
| lab-nessus (tuỳ chọn) | 172.30.50.40 | 18834 |

## 3. Mỗi "node" là gì

Một container `privileged` chạy **systemd** làm PID 1, bên trong có:
`k3s` (server hoặc agent) · `sshd` · `kube-bench` · `lynis` · `etcdctl`.

Trình tự khởi động:

1. `lab-init.service` đọc `LAB_PROFILE`, `LAB_ROLE` → chép cấu hình từ `profiles/<tên>/` vào `/etc/rancher/k3s/`.
2. `k3s.service` hoặc `k3s-agent.service` khởi động.
3. `lab-post.service` chỉnh quyền file do K3s sinh ra (cố ý làm yếu ở `weak`, siết ở `hardened`).

Muốn đổi cấu hình: sửa file trong `profiles/`, rồi `docker restart <node>`. Không cần build lại.

## 4. Giới hạn của việc giả lập (ghi vào báo cáo nếu dùng làm mẫu)

| Giả lập khác máy thật | Hệ quả khi audit |
|---|---|
| Các node dùng chung kernel WSL2 | Mục kernel/sysctl/module phản ánh máy ảo Docker, không phải "node" |
| Không có bootloader, phân vùng riêng, AppArmor, auditd | Nhiều mục CIS Ubuntu sẽ FAIL hoặc không áp dụng |
| Container `privileged` | Cô lập giữa "node" và máy ảo Docker gần như không có |
| `conntrack-max-per-core=0` ở mọi cụm | Khác mặc định K3s, bắt buộc khi chạy trong container |
| `hardened` đặt `kernel.panic=10`, `panic_on_oops=1`, `keys.root_max*` | Ảnh hưởng cả máy ảo Docker Desktop đến khi Docker khởi động lại |

## 5. Quy tắc an toàn

- Cụm `weak` **cố ý** bị tấn công được. Chỉ chạy trên máy cá nhân, không đổi `127.0.0.1` thành `0.0.0.0`.
- Ai chiếm được pod privileged ở `weak` có thể thoát ra máy ảo Docker, nơi có các container khác của bạn.
  Khi không học: `.\lab.ps1 stop` hoặc `./lab.sh stop`.
- Chỉ quét các địa chỉ trong `172.30.50.0/24`. Quét hệ thống khác cần được cho phép bằng văn bản.
- `secrets/` và `.env` chứa khoá thật của lab, không đưa lên Git.
