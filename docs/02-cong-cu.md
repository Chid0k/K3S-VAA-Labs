# Tra cứu công cụ

Mọi công cụ quét nằm trong toolbox (`.\lab.ps1 toolbox` / `./lab.sh toolbox`); kube-bench, Lynis, etcdctl nằm trên node.

| Công cụ | Dùng để | Script lab | Phiên bản | Bài |
|---|---|---|---|---|
| kubectl | kiểm kê, RBAC, configz | `audit-rbac.sh` | v1.36.8 | 2 |
| nmap | cổng, dịch vụ | `scan-network.sh` | theo Ubuntu 24.04 | 2 |
| kube-bench | CIS và tiêu chuẩn riêng | `audit-kube-bench.sh` | v0.17.0 | 3, 5 |
| testssl.sh | TLS | `scan-tls.sh` | v3.2.5 | 4 |
| etcdctl | sức khoẻ, thành viên etcd | – | v3.6.10 | 4 |
| Lynis | audit OS | `scan-host.sh` | theo Ubuntu 24.04 | 5 |
| kube-linter, Polaris | quét manifest | `scan-manifests.sh` | v0.8.3, 10.2.9 | 5 |
| Trivy | CVE, cấu hình, SBOM | `scan-trivy.sh` | 0.77.0 | 6 |
| Kubescape | khung NSA-CISA, MITRE | `scan-kubescape.sh` | 4.0.23 | 5 |
| Nessus | quét lỗ hổng, compliance | `read-nessus.py`, `validate-nessus-audit.py` | của bạn | 6 |

Chạy tất cả một lượt: `.\lab.ps1 audit` / `./lab.sh audit` → `reports/<thời-gian>/`.

## Kubescape

```text
kubescape scan framework nsa,mitre --kubeconfig /kube/internal/weak.yaml --exclude-namespaces kube-system
kubescape scan control C-0048 -v --kubeconfig /kube/internal/weak.yaml      # một control, kèm chi tiết
```

Đo trong lab (trước khi cài CTF): weak 55%, default 65%, hardened 85%. Framework cập nhật thì số thay đổi.

## Polaris và kube-linter

```text
polaris audit --audit-path /profiles/weak/manifests --format pretty
kube-linter lint /profiles/weak/manifests
```

## etcdctl (cụm hardened)

```text
E="sudo etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/var/lib/rancher/k3s/server/tls/etcd/server-ca.crt --cert=/var/lib/rancher/k3s/server/tls/etcd/client.crt --key=/var/lib/rancher/k3s/server/tls/etcd/client.key"
nssh hardened-server "$E endpoint status --cluster -w table"
```

Lưu ý khi dùng công cụ bảo mật: ghim phiên bản và xác minh nguồn trước khi nâng cấp, vì chính công cụ quét cũng là mục tiêu
tấn công chuỗi cung ứng.
