# Bài 3 — Audit CIS trên K3s và giới hạn của công cụ

Chạy có hướng dẫn: `.\lab.ps1 lesson 3` · `./lab.sh lesson 3`

## 1. Mục tiêu

- Chạy kube-bench đúng profile K3s và đọc kết quả.
- Xác minh phát hiện bằng 3 nguồn: khai báo, cấu hình hiệu lực, thử truy cập.
- Nhận ra **false negative**, **false positive**, mục không áp dụng.

## 2. Lý thuyết: K3s khác K8s khi audit CIS

CIS Kubernetes Benchmark: **1** control plane · **2** etcd · **3** cấu hình control plane · **4** worker · **5** policies.

| Nhóm mục | K8s | K3s |
|---|---|---|
| Quyền file manifest/unit (1.1.x, 4.1.1–2) | Kiểm trên file | Nhiều mục **không áp dụng** (`INFO`) |
| Tham số (1.2, 1.3, 1.4, 4.2) | `ps` / manifest | `journalctl` |
| Sửa lỗi | Sửa manifest | Sửa `config.yaml` (`kube-apiserver-arg`, `kubelet-arg`) rồi restart |
| etcd (mục 2) | Luôn có | Chỉ khi dùng etcd |
| Profile kube-bench | `cis-x.y` | **`k3s-cis-x.y`** |

| Trạng thái | Nghĩa |
|---|---|
| `PASS` | Công cụ thấy đạt (vẫn nên xác minh mục quan trọng) |
| `FAIL` | Không đạt: khắc phục hoặc lập ngoại lệ |
| `WARN` | Cần người đánh giá, **không được coi là đạt** |
| `INFO` | Không áp dụng: ghi lý do |

Kubelet (`:10250`) làm được mọi việc với pod trên node: `anonymous-auth=false`, `authorization-mode=Webhook`, `read-only-port=0`.

## 3. Hướng dẫn công cụ và lệnh

| Flag kube-bench | Ý nghĩa |
|---|---|
| `--config-dir /etc/kube-bench/cfg` | Thư mục benchmark |
| `--benchmark k3s-cis-1.11` | Profile K3s; không chỉ định thì dễ đoán sai |
| `--targets master,etcd,controlplane,node,policies` | Nhóm cần chạy |
| `--check 1.2.1,1.3.2` | Mục cụ thể |
| `--json` / `--junit` | Cho máy đọc |

| Script lab | Việc |
|---|---|
| `bash /lab/audit-kube-bench.sh [node...]` | Chạy qua SSH, lưu báo cáo, bảng tổng hợp |
| `bash /lab/effective-config.sh` | `configz` + thử truy cập thật |

Với K3s nên chạy kube-bench **trực tiếp trên node**: profile đọc `journalctl`, mà container của Job kube-bench không có journal của host.

## 4. Thực hành

```bash
nssh weak-server 'sudo kube-bench run --config-dir /etc/kube-bench/cfg --benchmark k3s-cis-1.11 --check 1.2.1 2>/dev/null'
nssh weak-server 'grep -A14 "id: 1.2.1$" /etc/kube-bench/cfg/k3s-cis-1.11/master.yaml'
bash /lab/audit-kube-bench.sh weak-server default-server hardened-server
```

```text
NODE                PASS  FAIL  WARN  INFO  CÁC MỤC FAIL
weak-server           46    18    54    14  1.1.13,1.1.15,...,4.3.1
default-server        63     3    52    14  1.2.26,1.2.30,4.2.4
hardened-server       86     0    32    14
```

### Ca 1: false negative trên agent

```bash
nssh weak-agent 'sudo kube-bench run --config-dir /etc/kube-bench/cfg --benchmark k3s-cis-1.11 --targets node --check 4.2.1,4.2.2,4.2.4 2>/dev/null'
```

Cả ba **PASS**. Thử thật:

```bash
echo "10250=$(http_code https://172.30.50.12:10250/pods) 10255=$(http_code http://172.30.50.12:10255/pods)"
kc weak get --raw /api/v1/nodes/weak-agent/proxy/configz | jq '.kubeletconfig | {anonymous: .authentication.anonymous.enabled, authz: .authorization.mode, readOnlyPort}'
nssh weak-agent 'grep -A2 "id: 4.2.1$" /etc/kube-bench/cfg/k3s-cis-1.11/node.yaml'
```

```text
10250=200 10255=200
{ "anonymous": true, "authz": "AlwaysAllow", "readOnlyPort": 10255 }
```

Lệnh audit tìm tham số **kube-apiserver**; agent không có apiserver nên nó tự `echo "--anonymous-auth=false"`.
Công cụ tự tạo ra bằng chứng "đạt". Kiểm chứng với kube-bench v0.17.0.

```bash
bash /lab/effective-config.sh
```

### Ca 2: false positive

```bash
nssh default-server 'sudo kube-bench run --config-dir /etc/kube-bench/cfg --benchmark k3s-cis-1.11 --targets node --check 4.2.4 --json 2>/dev/null' | jq -r '.Controls[].tests[].results[] | .status, .actual_value' | grep -oE 'PASS|FAIL|read-only-port=.*'
```

```text
FAIL
read-only-port=0"
```

Giá trị đúng là `0`, nhưng là tham số cuối dòng log nên dính `"`.

### CVE riêng của K3s

`weak-agent` không khai báo `read-only-port` mà 10255 vẫn mở: K3s 1.32 trước `1.32.4-rc1+k3s1` tự bật cổng này
(<https://nvd.nist.gov/vuln/detail/CVE-2025-46599>).

```bash
cat /profiles/weak/agent.yaml
```

## 5. Luyện tập

**Câu hỏi**

1. Vì sao mục 2 trên `weak`/`default` toàn `WARN`?
2. "0 FAIL" có nghĩa cụm an toàn không?
3. False negative và false positive, cái nào nguy hiểm hơn?
4. Ba cách đóng 10255; cách nào bền nhất?
5. Mục FAIL không sửa được thì ghi nhận thế nào?

**Yêu cầu thực hiện**

1. Phân tích 5 mục FAIL của `weak-server`: rủi ro, bằng chứng, cách sửa.
2. Khắc phục kubelet `weak-agent` (10250 trả 401, 10255 đóng), chứng minh bằng `effective-config.sh`, hoàn nguyên.
3. **Đồ án:** đưa cụm `weak` về: ẩn danh bị từ chối, server ≤ 3 FAIL, agent ≤ 1, SSH chỉ khoá, Secret mã hoá.
4. CTF: `Q1`, `Q2`.

Đáp án: [../dap-an/03.md](../dap-an/03.md)
