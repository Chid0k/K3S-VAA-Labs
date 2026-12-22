# K3S-VAA-Audit

Phòng lab **đánh giá lỗ hổng và audit (Vulnerability Assessment & Audit)** cho K3s, chạy hoàn toàn trên Docker:
3 cụm K3s với tư thế bảo mật khác nhau, bộ công cụ quét, 6 bài học có script hướng dẫn và 15 thử thách CTF.
Trọng tâm: **K3s khác K8s ở đâu** khi thu thập thông tin và audit theo CIS.

> [!WARNING]
> Lab **cố ý chứa cấu hình nguy hiểm** (API ẩn danh, pod privileged, mật khẩu yếu, K3s cũ). Chỉ chạy trên máy cá nhân,
> không đổi `127.0.0.1` thành `0.0.0.0`, không dùng cấu hình `weak` cho hệ thống thật. Chỉ quét hệ thống bạn được phép.

## Ba cụm

| Cụm | K3s | Đặc điểm | kube-bench FAIL (server / agent) |
|---|---|---|---|
| `weak` | v1.32.3+k3s1 | API và kubelet ẩn danh, 10255 mở, Secret plaintext, SSH yếu | 18 / 4 |
| `default` | v1.36.8+k3s1 | Cài đặt mặc định | 3 / 1 |
| `hardened` | v1.36.8+k3s1 | etcd, mã hoá Secret, audit log, PSA `restricted`, default-deny; tuỳ chọn HA | 0 / 0 |

Thêm: toolbox (kubectl, Trivy, Kubescape, kube-linter, Polaris, testssl.sh, nmap), registry mirror, WireGuard gateway,
Nessus (tuỳ chọn). Chi tiết: [kiến trúc lab](docs/01-kien-truc-lab.md) · [thành phần hệ thống K3s doanh nghiệp](docs/00-thanh-phan-he-thong.md).

## Yêu cầu

- Windows 10/11 với Docker Desktop (WSL2), hoặc Linux với Docker Engine và Compose v2; cgroup v2.
- RAM cho Docker: khoảng 4 GB khi chạy cả 3 cụm, nên cấp từ 8 GB. Ổ đĩa: khoảng 10 GB.
- Internet cho lần build đầu.

## Dựng toàn bộ hệ thống (all-in-one)

Toàn bộ định nghĩa nằm trong [`docker-compose.yml`](docker-compose.yml); hai script dưới đây sinh khoá, token, build, chạy,
chờ node healthy và xuất kubeconfig.

**Windows (PowerShell):**

```powershell
.\lab.ps1 up          # dựng cả 3 cụm + toolbox
.\lab.ps1 test        # kiểm tra hoạt động
```

Nếu PowerShell chặn script: `powershell -ExecutionPolicy Bypass -File .\lab.ps1 up`

**Linux:**

```bash
chmod +x lab.sh
./lab.sh up
./lab.sh test
```

| Việc | Windows | Linux |
|---|---|---|
| Một cụm | `.\lab.ps1 up weak` | `./lab.sh up weak` |
| hardened HA (3 control-plane) | `.\lab.ps1 up hardened -HA` | `./lab.sh up hardened --ha` |
| Vào toolbox | `.\lab.ps1 toolbox` | `./lab.sh toolbox` |
| Mở shell trong một node | `.\lab.ps1 shell weak-server` | `./lab.sh shell weak-server` |
| Chạy mọi công cụ đánh giá | `.\lab.ps1 audit` | `./lab.sh audit` |
| Trạng thái | `.\lab.ps1 status` | `./lab.sh status` |
| Tạm dừng / xoá sạch | `.\lab.ps1 stop` / `reset` | `./lab.sh stop` / `reset` |

## Danh sách bài học

Mỗi bài gồm: **Mục tiêu → Lý thuyết → Hướng dẫn → Thực hành → Luyện tập**, có đáp án và script chạy từng bước.

| Bài | Nội dung | Tài liệu | Đáp án | Cụm cần |
|---|---|---|---|---|
| 1 | K3s khác K8s ở đâu (góc nhìn security) | [bài 1](docs/lessons/01-k3s-khac-k8s.md) | [đáp án](docs/dap-an/01.md) | default, hardened |
| 2 | Thu thập thông tin: unauth, auth API, auth host | [bài 2](docs/lessons/02-thu-thap-thong-tin.md) | [đáp án](docs/dap-an/02.md) | cả 3 |
| 3 | Audit CIS trên K3s, false negative / positive | [bài 3](docs/lessons/03-audit-cis-k3s.md) | [đáp án](docs/dap-an/03.md) | cả 3 |
| 4 | Dữ liệu (SQLite/etcd, Secret, audit log) và mạng kiểu K3s | [bài 4](docs/lessons/04-du-lieu-va-mang.md) | [đáp án](docs/dap-an/04.md) | cả 3 |
| 5 | Tiêu chuẩn tuân thủ tự tạo và audit node | [bài 5](docs/lessons/05-tieu-chuan-tu-tao-va-audit-node.md) | [đáp án](docs/dap-an/05.md) | cả 3 |
| 6 | Đánh giá lỗ hổng (Trivy, Nessus) và đọc báo cáo | [bài 6](docs/lessons/06-danh-gia-lo-hong-va-bao-cao.md) | [đáp án](docs/dap-an/06.md) | cả 3 |

Chạy bài có hướng dẫn (tự khởi động cụm còn thiếu):

```text
.\lab.ps1 lesson            # danh sách
.\lab.ps1 lesson 2          # từng bước: Enter = chạy, s = bỏ qua, q = thoát
.\lab.ps1 lesson 2 -Auto    # chạy hết không hỏi
./lab.sh lesson 2 [--auto]  # Linux
```

[Tra cứu công cụ](docs/02-cong-cu.md)

## CTF

15 thử thách, 185 điểm, giải bằng thu thập và đọc bằng chứng. Flag **sinh ngẫu nhiên** mỗi lần cài và hiển thị **đã che**
(chỉ lộ đầu và cuối, ví dụ `FLAG{U1_a2********72}`).

```text
.\lab.ps1 ctf setup         # cần cả 3 cụm đang chạy          (Linux: ./lab.sh ctf setup)
.\lab.ps1 ctf list
.\lab.ps1 ctf submit U1 'FLAG{U1_...}'
.\lab.ps1 ctf score
```

Luật chơi: [docs/ctf.md](docs/ctf.md). Lời giải (đừng đọc trước): [docs/dap-an/ctf.md](docs/dap-an/ctf.md).

## Nessus

Lab không kèm Nessus hay license. Dùng Nessus trên máy bạn qua WireGuard (`.\lab.ps1 vpn`) hoặc container
(`.\lab.ps1 nessus`, cần activation code). Compliance `.audit` cần bản Professional/Expert.
File tuỳ biến: [`nessus/k3s-cis-lab.audit`](nessus/k3s-cis-lab.audit). Xem bài 6.

## Cấu trúc thư mục

```text
docker-compose.yml   lab.ps1   lab.sh
images/              Dockerfile cho node, toolbox, vpn, haproxy
profiles/            cấu hình weak | default | hardened; tiêu chuẩn tự tạo ở profiles/common
scripts/toolbox/     script đánh giá, CTF, script từng bài (lessons/)
nessus/              file .audit và báo cáo mẫu (dữ liệu tự tạo)
docs/                tài liệu, bài học, đáp án
```

Sinh ra khi chạy và **không** đưa lên Git: `.env`, `secrets/`, `kubeconfig/`, `reports/`.

## Đã kiểm chứng và chưa kiểm chứng

Đã chạy thật trên Windows 11 + Docker Desktop: dựng 3 cụm, `lab test`, HA và failover etcd, khôi phục snapshot,
kube-bench, các công cụ trong toolbox, mọi khối lệnh ` ```bash ` trong bài học, 6 script bài học, đủ 15 lời giải CTF.

**Chưa kiểm chứng:**

- Quét bằng giao diện Nessus (chỉ kiểm SSH + sudo, lệnh trong `.audit` và script đọc báo cáo).
- Import cấu hình WireGuard vào Windows (mới kiểm đường hầm từ một container).
- Falco (chỉ giới thiệu).
- `lab.sh` trên máy Linux thật (mới thử trong container Linux nối với Docker Desktop).

## Giới hạn của giả lập

Node là container `privileged` dùng chung kernel với máy ảo Docker, không có bootloader, AppArmor, auditd; vì vậy các mục
CIS cấp hệ điều hành không phản ánh máy thật. Cụm `hardened` đặt vài sysctl (`kernel.panic`, `panic_on_oops`, `keys.*`)
ảnh hưởng cả máy ảo Docker đến khi khởi động lại Docker. Trên Linux, kernel đó **là kernel máy bạn**: nên chạy trong máy ảo.
