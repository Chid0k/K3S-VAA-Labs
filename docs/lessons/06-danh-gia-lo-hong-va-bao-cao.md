# Bài 6 — Đánh giá lỗ hổng và đọc báo cáo

Chạy có hướng dẫn: `.\lab.ps1 lesson 6` · `./lab.sh lesson 6`

## 1. Mục tiêu

- Quét CVE của image và của chính K3s, ưu tiên đúng thứ tự.
- Chuẩn bị mục tiêu, credential cho Nessus và đọc báo cáo.

## 2. Lý thuyết: K3s khác K8s khi quản lý lỗ hổng

| | K8s | K3s |
|---|---|---|
| Vá CoreDNS, ingress, containerd | từng thành phần | đi theo **phiên bản K3s**; tự đổi image có thể bị K3s ghi đè |
| Binary cần theo dõi | nhiều (apiserver, kubelet, etcd...) | một `k3s`, kèm nhiều thư viện nhúng |
| Advisory | kubernetes.io | thêm <https://github.com/k3s-io/k3s/security/advisories> |

| Khái niệm | Nghĩa |
|---|---|
| CVE / CVSS | Mã lỗ hổng / mức nghiêm trọng kỹ thuật |
| EPSS | Xác suất bị khai thác trong 30 ngày |
| CISA KEV | Đang bị khai thác thật |

Thứ tự ưu tiên: KEV → lộ ra mạng và có bản vá → EPSS → CVSS → phần còn lại theo SLA.

| Nessus | Quét CVE | Compliance (`.audit`) |
|---|---|---|
| Essentials (miễn phí, 5 IP) | Có | **Không** |
| Professional / Expert | Có | Có |

Nguồn: <https://www.tenable.com/products/nessus/nessus-faq>.

## 3. Hướng dẫn công cụ và lệnh

| Trivy | Ý nghĩa |
|---|---|
| `trivy image <img>` | quét image |
| `--severity HIGH,CRITICAL` | lọc mức |
| `--ignore-unfixed` | chỉ cái đã có bản vá |
| `--format cyclonedx` | sinh SBOM |
| `--exit-code 1` | làm CI thất bại |
| `trivy k8s` | quét cả cụm (`bash /lab/scan-trivy.sh`) |

**Nessus** (phần giao diện **chưa kiểm chứng trong lab này**; đường mạng, SSH + sudo, `.audit` và script đọc báo cáo đã kiểm chứng).

Windows không định tuyến được tới IP container, chọn một:

```text
.\lab.ps1 vpn       # rồi import secrets\vpn\windows-client.conf vào WireGuard for Windows, Activate
.\lab.ps1 nessus    # Nessus trong lab: https://127.0.0.1:18834 (cần activation code riêng)
```

Cấu hình scan:

1. *Advanced Scan*, targets `172.30.50.11,.12,.21,.22,.31,.32` (Essentials: tối đa 5).
2. *Credentials → SSH*: public key, user `auditor`, key `secrets/lab_key`, elevate bằng `sudo`.
3. *Port scanning*: `1-65535` để không sót NodePort, 10250, 10255.
4. *Compliance* (Professional): CIS Ubuntu 24.04 và custom audit `nessus/k3s-cis-lab.audit`.

Đọc báo cáo theo thứ tự: (1) *Nessus Scan Information* có `Credentialed checks : yes` không; (2) phạm vi host/cổng, ngày plugin;
(3) severity cùng VPR/EPSS/KEV; (4) *Plugin Output*; (5) xác minh tay trước khi ghi Critical; (6) compliance `PASSED/FAILED/WARNING`.

## 4. Thực hành

```bash
for c in weak default; do echo "== $c: $(kc $c get nodes -o jsonpath='{.items[0].status.nodeInfo.kubeletVersion}')"; kc $c -n kube-system get deploy -o jsonpath='{range .items[*]}{.spec.template.spec.containers[0].image}{"\n"}{end}'; done
trivy image --quiet --severity CRITICAL --ignore-unfixed --scanners vuln nginx:1.21.0 | head -30
trivy image --quiet --severity HIGH,CRITICAL --scanners vuln --format json -o /tmp/n.json nginx:1.21.0
jq -r '[.Results[].Vulnerabilities[]?] | "tong=\(length) co_ban_va=\([.[]|select(.FixedVersion!=null and .FixedVersion!="")]|length)"' /tmp/n.json
jq -r '.Metadata.OS | "\(.Family) \(.Name) het_ho_tro=\(.EOSL)"' /tmp/n.json
```

```text
tong=165 co_ban_va=132
debian 10.10 het_ho_tro=true
```

(Số liệu thay đổi theo ngày cập nhật cơ sở dữ liệu.)

```bash
trivy image --quiet --format cyclonedx -o /reports/sbom-nginx.json nginx:1.27-alpine && jq '.components | length' /reports/sbom-nginx.json
curl -s http://172.30.50.5:5000/v2/_catalog | head -c 300; echo
```

Chuỗi cung ứng: ghim phiên bản/digest, kiểm checksum (xem `images/node/Dockerfile`), ký image; registry của lab **không xác thực, HTTP** — ghi thành phát hiện.

**Đọc báo cáo** — file mẫu **tự tạo** (không phải kết quả quét thật, plugin ID 9000xx không tồn tại):

```bash
python3 /lab/read-nessus.py /nessus/sample/SAMPLE-synthetic.nessus
python3 /lab/read-nessus.py /nessus/sample/SAMPLE-synthetic.nessus --csv /reports/findings.csv && head -3 /reports/findings.csv
```

```text
HOST              CRED   Critical  High      Medium    Low       Info
172.30.50.11      false  2         1         1         1         0
172.30.50.31      true   0         0         0         1         1
```

Báo cáo thật: chép `.nessus` vào `reports/` rồi `python3 /lab/read-nessus.py /reports/ten-file.nessus`.

Công cụ khác đáng biết (chưa đóng gói): Trivy Operator, Harbor, Falco (phát hiện lúc chạy), Wazuh, OpenVAS.
`kube-hunter` đã ngừng phát triển.

## 5. Luyện tập

**Câu hỏi**

1. CVE 9.8 trong gói không dùng và CVE 7.5 lộ Internet đang trong KEV: sửa cái nào trước?
2. Host `.11` trong file mẫu có `Credentialed_Scan=false`. Ảnh hưởng gì?
3. Scanner báo CVE theo phiên bản SSH nhưng Ubuntu đã backport. Gọi là gì, xác minh sao?
4. CVE nằm trong CoreDNS đóng gói của K3s thì vá thế nào?
5. Tài khoản quét `NOPASSWD: ALL` trong lab, production nên thế nào?

**Yêu cầu thực hiện**

1. Kế hoạch vá cụm `weak`: ưu tiên, hành động, thời hạn, cách kiểm chứng.
2. Báo cáo 1 trang từ file mẫu: tóm tắt, ưu tiên, giới hạn.
3. (Nếu có Nessus) quét `weak` không và có credential, so sánh.
4. CTF: `Q4`.

Đáp án: [../dap-an/06.md](../dap-an/06.md)
