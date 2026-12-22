# Hướng dẫn kube-bench: chạy bằng Docker và đưa binary vào node để đánh giá

Tài liệu này gồm hai phần:

1. **Phần A**: cài và chạy kube-bench bằng Docker (image `aquasec/kube-bench`), để kiểm tra công cụ và cấu hình benchmark.
2. **Phần B**: copy binary và bộ cấu hình vào các node K3s của lab, rồi chạy kube-bench trực tiếp trên node.

Phiên bản dùng trong lab: **kube-bench v0.17.0**. Benchmark K3s: `k3s-cis-1.11`. Phiên bản này khớp với `images/node/Dockerfile`.

> [!NOTE]
> Trong lab, node đã có sẵn `/usr/local/bin/kube-bench` và `/etc/kube-bench/cfg`. Phần B chỉ cần khi bạn muốn thay bản khác, thử cấu hình mới, hoặc đưa công cụ vào một node tự tạo.

---

## Phần A: Cài đặt kube-bench bằng Docker

### A.1. Yêu cầu

- Docker Engine hoặc Docker Desktop đang chạy (`docker version`).
- Máy có kiến trúc `x86_64` / `amd64`. Image `aquasec/kube-bench:v0.17.0` là bản amd64 và cũng có bản arm64 cho máy ARM.

### A.2. Kéo image và kiểm tra

```bash
docker pull aquasec/kube-bench:v0.17.0
docker run --rm aquasec/kube-bench:v0.17.0 version
# v0.17.0
```

Xem danh sách benchmark có sẵn trong image (thư mục cấu hình mặc định là `/opt/kube-bench/cfg`):

```bash
docker run --rm --entrypoint sh aquasec/kube-bench:v0.17.0 -c 'ls /opt/kube-bench/cfg'
```

Phải thấy `cis-1.11` và `k3s-cis-1.11` trong danh sách.

### A.3. Chạy kube-bench trong container

Nếu chạy trên một máy Linux thật (không phải node lab), cần mount đường dẫn hệ thống và chia sẻ PID của host để kube-bench đọc được tiến trình, file cấu hình và systemd:

```bash
docker run --rm --pid=host \
  -v /etc:/etc:ro \
  -v /var/lib:/var/lib:ro \
  -v /lib/systemd:/lib/systemd:ro \
  -v /usr/bin:/usr/bin:ro \
  aquasec/kube-bench:v0.17.0 \
  run --config-dir /opt/kube-bench/cfg --benchmark k3s-cis-1.11 --targets node
```

Lưu kết quả ra JSON để đọc bằng `jq`:

```bash
docker run --rm --pid=host -v /etc:/etc:ro -v /var/lib:/var/lib:ro \
  -v /lib/systemd:/lib/systemd:ro -v /usr/bin:/usr/bin:ro \
  aquasec/kube-bench:v0.17.0 \
  run --config-dir /opt/kube-bench/cfg --benchmark k3s-cis-1.11 --targets node --json \
  > kube-bench-node.json
```

> [!WARNING]
> **Với Docker Desktop trên Windows, cách trên không kiểm tra node lab.** Container chạy trong VM của Docker Desktop, nên kết quả là VM đó, không phải các container `weak-agent`, `default-server`... Để đánh giá node lab, dùng **Phần B**.

### A.4. Lưu ý khi chạy kube-bench trên K3s

- Profile K3s đọc log `journalctl`. Vì vậy nên chạy kube-bench **trực tiếp trên node**, không chạy trong container riêng (xem [bài 3](lessons/03-audit-cis-k3s.md)).
- Tham số `--benchmark` phải là `k3s-cis-1.11`. Nếu không chỉ định, kube-bench chọn profile Kubernetes thường và kết quả sai.
- Node worker (agent) dùng `--targets node`. Control-plane (server) dùng `--targets master,node` nếu cần kiểm tra cả hai.

---

## Phần B: Đưa binary kube-bench vào node lab

Các node lab là container Ubuntu 24.04 chạy systemd (xem `docker-compose.yml`). Có ba bước: lấy binary và cấu hình từ image, copy vào node, rồi kiểm tra.

### B.1. Lấy binary và cấu hình từ image

Dùng `docker create` để tạo container tạm (không chạy), rồi `docker cp` ra thư mục trên máy host. Thư mục này nằm ngoài repo để không lẫn vào git:

```bash
mkdir -p ~/kube-bench-dist
cid=$(docker create aquasec/kube-bench:v0.17.0)
docker cp "$cid:/usr/local/bin/kube-bench" ~/kube-bench-dist/kube-bench
docker cp "$cid:/opt/kube-bench/cfg" ~/kube-bench-dist/cfg
docker rm "$cid"
ls -la ~/kube-bench-dist
```

Trên Windows (PowerShell), thay `~/kube-bench-dist` bằng `$HOME\kube-bench-dist`. Lệnh giống nhau, chỉ khác cú pháp biến.

### B.2. Chọn đích đến trong node

Không copy vào `/tmp` của node. Trong image node, `/tmp` là **tmpfs với cờ `noexec`** (`mount | grep /tmp`). Khi `docker cp` vào `/tmp`, lệnh vẫn báo thành công nhưng file bị che bởi mount và không xuất hiện. Đã kiểm chứng trên `weak-agent`.

| Mục đích | Đích đến trong node |
|---|---|
| Thử nghiệm, không ghi đè bản có sẵn | `/root/kube-bench` và `/root/kb-cfg` |
| Thay bản cài sẵn trong node | `/usr/local/bin/kube-bench` và `/etc/kube-bench/cfg` |

Thử nghiệm trước, thay bản cài sẵn sau.

### B.3. Copy vào một node

Dưới Git Bash, đặt `MSYS_NO_PATHCONV=1` để tránh đổi đường dẫn bắt đầu bằng `/` thành đường dẫn Windows. Ví dụ dưới đây copy vào `weak-agent`:

```bash
export MSYS_NO_PATHCONV=1
NODE=weak-agent

docker cp ~/kube-bench-dist/kube-bench "$NODE:/root/kube-bench"
docker cp ~/kube-bench-dist/cfg "$NODE:/root/kb-cfg"
docker exec "$NODE" chmod +x /root/kube-bench
```

Copy vào nhiều node cùng lúc:

```bash
export MSYS_NO_PATHCONV=1
for NODE in weak-server weak-agent default-server default-agent hardened-server hardened-agent; do
  docker cp ~/kube-bench-dist/kube-bench "$NODE:/root/kube-bench"
  docker cp ~/kube-bench-dist/cfg "$NODE:/root/kb-cfg"
  docker exec "$NODE" chmod +x /root/kube-bench
done
```

Trong PowerShell (không cần biến `MSYS_NO_PATHCONV`):

```powershell
foreach ($n in 'weak-agent','default-agent') {
  docker cp "$HOME\kube-bench-dist\kube-bench" "${n}:/root/kube-bench"
  docker cp "$HOME\kube-bench-dist\cfg" "${n}:/root/kb-cfg"
  docker exec $n chmod +x /root/kube-bench
}
```

### B.4. Kiểm tra và chạy trên node

Kiểm tra binary, sau đó chạy với thư mục cấu hình vừa copy:

```bash
docker exec weak-agent /root/kube-bench version
docker exec weak-agent /root/kube-bench run --config-dir /root/kb-cfg \
  --benchmark k3s-cis-1.11 --targets node --check 4.2.1
```

Kết quả: lệnh trả về `v0.17.0`, rồi báo số mục PASS/FAIL/WARN/INFO. Kiểm chứng lúc viết tài liệu: `weak-agent` chạy được binary từ `/root` và đọc được `kb-cfg`.

Chạy toàn bộ mục trên một node server (control-plane):

```bash
docker exec weak-server /root/kube-bench run --config-dir /root/kb-cfg \
  --benchmark k3s-cis-1.11 --targets master,node
```

Xuất JSON từ node để đưa vào báo cáo:

```bash
docker exec weak-agent /root/kube-bench run --config-dir /root/kb-cfg \
  --benchmark k3s-cis-1.11 --targets node --json > ~/kube-bench-dist/weak-agent.json
```

### B.5. Thay bản có sẵn trong node (tuỳ chọn)

Chỉ làm khi cần thay bản kube-bench mà node đang dùng. Ghi đè `/usr/local/bin/kube-bench` và thư mục cấu hình:

```bash
docker exec weak-agent sh -c 'cp /usr/local/bin/kube-bench /usr/local/bin/kube-bench.bak'
docker cp ~/kube-bench-dist/kube-bench weak-agent:/usr/local/bin/kube-bench
docker exec weak-agent chmod +x /usr/local/bin/kube-bench
docker exec weak-agent sh -c 'rm -rf /etc/kube-bench/cfg.bak; mv /etc/kube-bench/cfg /etc/kube-bench/cfg.bak'
docker cp ~/kube-bench-dist/cfg weak-agent:/etc/kube-bench/cfg
docker exec weak-agent kube-bench version
```

Khôi phục bản cũ:

```bash
docker exec weak-agent sh -c 'mv /usr/local/bin/kube-bench.bak /usr/local/bin/kube-bench; rm -rf /etc/kube-bench/cfg; mv /etc/kube-bench/cfg.bak /etc/kube-bench/cfg'
```

### B.6. Dọn dẹp

Xoá file thử nghiệm sau khi xong:

```bash
docker exec weak-agent rm -rf /root/kube-bench /root/kb-cfg
```

> [!NOTE]
> `docker cp` ghi vào lớp của container. Khi container được tạo lại (`docker compose up --force-recreate`, `./lab.sh reset` hoặc `.\lab.ps1 reset`), các file copy vào sẽ mất. Dữ liệu K3s nằm trong volume thì không bị ảnh hưởng.

---

## Phần C: Kiểm tra nhanh

| Bước | Lệnh | Kết quả mong đợi |
|---|---|---|
| Image | `docker run --rm aquasec/kube-bench:v0.17.0 version` | `v0.17.0` |
| Binary trên node | `docker exec weak-agent /root/kube-bench version` | `v0.17.0` |
| Cấu hình | `docker exec weak-agent ls /root/kb-cfg` | Có `k3s-cis-1.11` |
| Chạy trên node | `docker exec weak-agent /root/kube-bench run --config-dir /root/kb-cfg --benchmark k3s-cis-1.11 --targets node --check 4.2.1` | Có dòng tổng hợp PASS/FAIL/WARN/INFO |

## Lỗi thường gặp

| Triệu chứng | Nguyên nhân | Cách xử lý |
|---|---|---|
| `docker cp` báo thành công nhưng file không có trong `/tmp` | `/tmp` là tmpfs che lớp container | Dùng `/root` (xem B.2) |
| `exec format error` hoặc `not found` khi chạy binary | Sai kiến trúc (ví dụ host ARM, image amd64) | Dùng image đúng kiến trúc, hoặc chạy `uname -m` trong node để kiểm tra |
| `cannot find benchmark` | Sai đường dẫn `--config-dir` hoặc tên benchmark | Kiểm tra `ls /root/kb-cfg`, dùng `k3s-cis-1.11` |
| Mục kiểm tra báo lỗi tìm `kube-apiserver` trên agent | Profile control-plane chạy trên node worker | Dùng `--targets node` cho agent (xem [bài 3](lessons/03-audit-cis-k3s.md)) |
| Đường dẫn bị đổi thành `C:/...` trong lệnh `docker cp` | Git Bash tự chuyển đường dẫn | `export MSYS_NO_PATHCONV=1` hoặc dùng PowerShell |

## Liên quan

- [Bài 3: Audit CIS trên K3s](lessons/03-audit-cis-k3s.md): cách đọc kết quả và giới hạn của kube-bench với K3s.
- [Công cụ trong lab](02-cong-cu.md): vị trí kube-bench trong toolbox và trên node.
- `scripts/toolbox/audit-kube-bench.sh`: chạy kube-bench qua SSH trên mọi node, lưu báo cáo.
