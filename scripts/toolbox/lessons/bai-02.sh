#!/bin/bash
# NEED: weak default hardened
. /lab/guide.sh
title "Bài 2 - Thu thập thông tin cụm: unauth, auth API, auth host"
need weak default hardened
goal "Phân loại thông tin theo mức truy cập" "Thu thập bằng lệnh tay và bằng script"
[ -f /reports/ctf/auditor-default.yaml ] || step "Cài CTF và kubeconfig quyền thấp" 'bash /lab/ctf.sh setup'
info "PHẦN A - Không xác thực"
step "Quét cổng cụm weak" 'nmap -Pn -sT --open -p 22,80,443,6443,10249,10250,10255,10257,10259,30000-30500 172.30.50.11'
step "So sánh 3 cụm qua mã HTTP" 'for ip in 172.30.50.11 172.30.50.21 172.30.50.31; do echo "$ip api=$(http_code https://$ip:6443/version) kubelet=$(http_code https://$ip:10250/pods) ro=$(http_code http://$ip:10255/pods)"; done'
step "Thông tin lộ qua chứng chỉ TLS" 'openssl s_client -connect 172.30.50.21:6443 </dev/null 2>/dev/null | openssl x509 -noout -issuer -enddate -ext subjectAltName'
info "PHẦN B - Xác thực API bằng quyền tối thiểu"
step "Được làm gì" 'kubectl --kubeconfig /reports/ctf/auditor-default.yaml auth can-i --list | head -20'
step "Kiểm kê image đang chạy" "kubectl --kubeconfig /reports/ctf/auditor-default.yaml get pods -A -o json | jq -r '.items[].spec.containers[].image' | sort | uniq -c"
step "Kiểm kê RBAC và workload rủi ro (dùng quyền admin)" 'bash /lab/audit-rbac.sh weak'
info "PHẦN C - Xác thực host"
step "Quyền file kubeconfig thành phần (phải 600)" "nssh weak-server 'sudo find /var/lib/rancher/k3s/server/cred -type f -printf \"%m %u %p\n\"'"
step "Tài khoản có shell và nhóm sudo" "nssh weak-server 'getent passwd | grep -E \"sh\$\"; getent group sudo'"
info "PHẦN D - Tự động hoá"
step "Thu thập unauth cụm weak" 'bash /lab/collect-info.sh weak unauth'
step "Thu thập API cụm default bằng quyền thấp" 'KCFG=/reports/ctf/auditor-default.yaml bash /lab/collect-info.sh default api'
practice "Lập bảng thông tin / mức truy cập / lệnh / độ nhạy" "CTF: U1 U2 U3 U4 Q5 A1 A2 H1 H2  (ctf list)"
finish 02
