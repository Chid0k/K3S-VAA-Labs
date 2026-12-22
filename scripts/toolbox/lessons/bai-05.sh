#!/bin/bash
# NEED: weak default hardened
. /lab/guide.sh
title "Bài 5 - Tiêu chuẩn tuân thủ tự tạo và audit node"
need weak default hardened
goal "Chuyển chính sách nội bộ thành kiểm tra tự động" "Audit hệ điều hành node"
info "PHẦN A - Tiêu chuẩn tự tạo"
step "Benchmark kube-bench tự viết" 'for n in weak-server default-server hardened-server; do echo "== $n"; nssh $n "sudo kube-bench run --config-dir /opt/lab/profiles/common/kube-bench --benchmark mycorp-1.0 --targets node 2>/dev/null" | grep -E "^\[(PASS|FAIL|WARN)\]"; done'
step "Kiểm chứng file Nessus .audit trên node" 'python3 /lab/validate-nessus-audit.py'
printf 'apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: bad}\nspec:\n  selector: {matchLabels: {a: b}}\n  template:\n    metadata: {labels: {a: b}}\n    spec:\n      containers: [{name: x, image: "nginx:latest"}]\n' >/tmp/bad.yaml
step "Luật Rego riêng cho Trivy trên manifest xấu" 'trivy config --quiet --config-check /profiles/common/rego --check-namespaces user /tmp/bad.yaml | grep MYCORP'
vap() {
  kc default create ns policy-test >/dev/null; kc default label ns policy-test mycorp.lab/enforce=true >/dev/null
  kc default apply -f /profiles/common/policies/vap-require-tag.yaml >/dev/null; sleep 8
  kc default -n policy-test run a --image=nginx:latest --dry-run=server 2>&1
  kc default delete -f /profiles/common/policies/vap-require-tag.yaml >/dev/null; kc default delete ns policy-test >/dev/null
}
step "Chặn ngay khi triển khai bằng ValidatingAdmissionPolicy (áp dụng, thử, gỡ)" 'vap'
info "PHẦN B - Audit node"
step "Cấu hình SSH hiệu lực" 'for n in weak-server default-server hardened-server; do echo "== $n"; nssh $n "sudo sshd -T | grep -E \"^(permitrootlogin|passwordauthentication|maxauthtries|x11forwarding) \""; done'
step "Lynis trên 3 server" 'bash /lab/scan-host.sh weak-server default-server hardened-server'
step "Gợi ý về SSH của Lynis" 'grep "^suggestion\[\]=SSH" $(ls -td /reports/*/lynis | head -1)/weak-server.dat | head -6'
practice "Thêm mục MC.2.5 (secrets-encryption) vào benchmark và .audit" "Phân loại 5 gợi ý Lynis" "CTF: Q3"
finish 05
