# Bài 5 — Tiêu chuẩn tuân thủ tự tạo và audit node

Chạy có hướng dẫn: `.\lab.ps1 lesson 5` · `./lab.sh lesson 5`

## 1. Mục tiêu

- Chuyển chính sách nội bộ thành kiểm tra tự động ở 4 công cụ.
- Audit hệ điều hành node (SSH, tài khoản, hardening).

## 2. Lý thuyết: K3s khác K8s

Benchmark có sẵn cho kubeadm (nhất là audit "CIS Kubernetes" của Nessus) tìm tiến trình và file **không tồn tại** trên K3s,
nên tổ chức dùng K3s thường phải tự viết kiểm tra. Kiểm tra riêng cho K3s cần đọc journal, `config.yaml`,
`kubelet.conf.d/` và dùng lệnh `k3s ...`.

Quy trình xây tiêu chuẩn: (1) viết yêu cầu đo được; (2) xác định bằng chứng; (3) **thử trên máy đạt và máy không đạt**;
(4) quản lý phiên bản, người duyệt, ngoại lệ.

| Công cụ | Đối tượng | Khi nào |
|---|---|---|
| kube-bench (YAML tự viết) | Node | Định kỳ |
| Nessus `.audit` | Node qua SSH | Đợt audit chính thức |
| Trivy + Rego | Manifest, cụm | Trong CI |
| ValidatingAdmissionPolicy / Kyverno | Lúc tạo tài nguyên | Chặn ngay |

Node bị chiếm thì mọi kiểm soát Kubernetes phía trên mất tác dụng, nên audit OS là bắt buộc.

## 3. Hướng dẫn công cụ và lệnh

**kube-bench tự viết** — `profiles/common/kube-bench/mycorp-1.0/node.yaml`:

```yaml
- id: MC.2.1
  text: "Cong kubelet read-only 10255 phai dong"
  audit: "sh -c 'ss -ltn | grep -q \":10255 \" && echo PORT_OPEN || echo PORT_CLOSED'"
  tests:
    test_items:
      - flag: "PORT_CLOSED"          # chuỗi phải có trong output
  remediation: "kubelet-arg read-only-port=0"
  scored: true                       # false: không đạt chỉ WARN
```

`type: "manual"` cho mục cần người đánh giá; `compare: {op: bitmask, value: "600"}` cho quyền file.

**Nessus `.audit`** — `nessus/k3s-cis-lab.audit`:

```text
<custom_item>
  type        : CMD_EXEC
  cmd         : "ss -ltn | grep -q ':10255 ' && echo NONCOMPLIANT || echo COMPLIANT"
  expect      : "^COMPLIANT"
</custom_item>
```

> Lỗi thật đã gặp khi viết file này: `expect : "COMPLIANT"` khớp cả `NONCOMPLIANT`, khiến mọi node "đạt".
> Phải neo `^`. Chỉ phát hiện được nhờ chạy thử trên node cấu hình sai.

**Audit node**

| Lệnh | Giải thích |
|---|---|
| `sshd -T` | cấu hình SSH **hiệu lực** (đã gộp include) |
| `lynis audit system --quick` | rà soát toàn hệ thống |
| `lynis show details <ID>` | chi tiết một kiểm tra |

## 4. Thực hành

```bash
for n in weak-server default-server hardened-server; do
  echo "== $n"; nssh $n 'sudo kube-bench run --config-dir /opt/lab/profiles/common/kube-bench --benchmark mycorp-1.0 --targets node 2>/dev/null' | grep -E '^\[(PASS|FAIL|WARN)\]'
done
python3 /lab/validate-nessus-audit.py
```

Kết quả: `weak` FAIL 4 mục, `default` 2, `hardened` 0.

**Rego cho Trivy** (`profiles/common/rego/`):

```bash
cat > /tmp/bad.yaml <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata: {name: bad}
spec:
  selector: {matchLabels: {a: b}}
  template:
    metadata: {labels: {a: b}}
    spec:
      containers: [{name: x, image: "nginx:latest"}]
YAML
trivy config --quiet --config-check /profiles/common/rego --check-namespaces user /tmp/bad.yaml | grep MYCORP
```

```text
MYCORP-001 (HIGH): Container 'x' dung tag latest
MYCORP-002 (MEDIUM): Container 'x' thieu limits.memory
```

**Chặn lúc triển khai** (tính năng có sẵn, không cần cài thêm):

```bash
# [thay-doi-cum] áp dụng, thử, rồi gỡ
kc default create ns policy-test; kc default label ns policy-test mycorp.lab/enforce=true
kc default apply -f /profiles/common/policies/vap-require-tag.yaml; sleep 8
kc default -n policy-test run a --image=nginx:latest --dry-run=server 2>&1 || true
kc default delete -f /profiles/common/policies/vap-require-tag.yaml; kc default delete ns policy-test
```

**Kyverno** (đã thử v1.20.0; bản này **không còn nhận** `ClusterPolicy` kiểu cũ):

```text
kc default apply --server-side -f https://github.com/kyverno/kyverno/releases/download/v1.20.0/install.yaml
kc default -n kyverno wait --for=condition=Available deploy --all --timeout=300s
kc default apply -f /profiles/common/policies/kyverno-disallow-privileged.yaml
# gỡ: xoá policy, kubectl delete -f install.yaml, rồi xoá webhook còn sót:
kc default delete validatingwebhookconfiguration,mutatingwebhookconfiguration -l webhook.kyverno.io/managed-by=kyverno
```

**Audit node:**

```bash
for n in weak-server default-server hardened-server; do
  echo "== $n"; nssh $n 'sudo sshd -T | grep -E "^(permitrootlogin|passwordauthentication|maxauthtries|x11forwarding) "'
done
bash /lab/scan-host.sh weak-server default-server hardened-server
grep '^suggestion\[\]=SSH' $(ls -td /reports/*/lynis | head -1)/weak-server.dat | head -6
```

```text
weak-server        hardening_index=61   warnings=1   suggestions=52
default-server     hardening_index=64   warnings=1   suggestions=50
hardened-server    hardening_index=70   warnings=1   suggestions=43
```

Giới hạn: node là container nên kernel, module, bootloader, AppArmor, auditd, phân vùng **không đánh giá được**.

## 5. Luyện tập

**Câu hỏi**

1. `scored: false` và `type: manual` khác gì khi báo cáo?
2. Audit phát hiện và admission chặn: vì sao cần cả hai?
3. `failurePolicy: Fail` có rủi ro vận hành gì?
4. Làm sao biết một kiểm tra tự viết không "luôn PASS"?
5. `hardening_index` 70 nghĩa là đạt 70% CIS?

**Yêu cầu thực hiện**

1. Thêm `MC.2.5`: server phải bật secrets-encryption. Chạy trên `default` (FAIL) và `hardened` (PASS).
2. Thêm một mục tương tự của riêng bạn vào `.audit`, kiểm bằng `validate-nessus-audit.py`.
3. Phân loại 5 gợi ý Lynis của `hardened-server`: sửa được / không áp dụng / chấp nhận.
4. CTF: `Q3`.

Đáp án: [../dap-an/05.md](../dap-an/05.md)
