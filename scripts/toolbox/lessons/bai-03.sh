#!/bin/bash
# NEED: weak default hardened
. /lab/guide.sh
title "Bài 3 - Audit CIS trên K3s và giới hạn của công cụ"
need weak default hardened
goal "Chạy đúng profile K3s" "Nhận ra false negative, false positive và mục không áp dụng"
step "Một mục CIS và phần Remediations (sửa qua config.yaml, không qua manifest)" "nssh weak-server 'sudo kube-bench run --config-dir /etc/kube-bench/cfg --benchmark k3s-cis-1.11 --check 1.2.1 2>/dev/null'"
step "Lệnh audit thật của profile K3s: đọc journal" "nssh weak-server 'grep -A14 \"id: 1.2.1\$\" /etc/kube-bench/cfg/k3s-cis-1.11/master.yaml'"
step "Mục không áp dụng với K3s (INFO)" "nssh weak-server 'sudo kube-bench run --config-dir /etc/kube-bench/cfg --benchmark k3s-cis-1.11 --check 4.1.1,4.1.2 2>/dev/null | head -12'"
step "So sánh 3 cụm" 'bash /lab/audit-kube-bench.sh weak-server default-server hardened-server'
info "FALSE NEGATIVE trên agent"
step "kube-bench đánh giá weak-agent" "nssh weak-agent 'sudo kube-bench run --config-dir /etc/kube-bench/cfg --benchmark k3s-cis-1.11 --targets node --check 4.2.1,4.2.2,4.2.4 2>/dev/null'"
step "Thử truy cập thật" 'echo "10250=$(http_code https://172.30.50.12:10250/pods) 10255=$(http_code http://172.30.50.12:10255/pods)"'
step "Cấu hình đang có hiệu lực (configz)" "kc weak get --raw /api/v1/nodes/weak-agent/proxy/configz | jq '.kubeletconfig | {anonymous: .authentication.anonymous.enabled, authz: .authorization.mode, readOnlyPort}'"
step "Nguyên nhân: lệnh audit tìm kube-apiserver, agent không có" "nssh weak-agent 'grep -A2 \"id: 4.2.1\$\" /etc/kube-bench/cfg/k3s-cis-1.11/node.yaml'"
step "Bảng hiệu lực toàn lab" 'bash /lab/effective-config.sh'
info "FALSE POSITIVE"
step "Giá trị bị dính dấu nháy cuối dòng log" "nssh default-server 'sudo kube-bench run --config-dir /etc/kube-bench/cfg --benchmark k3s-cis-1.11 --targets node --check 4.2.4 --json 2>/dev/null' | jq -r '.Controls[].tests[].results[] | .status, .actual_value' | grep -oE 'PASS|FAIL|read-only-port=.*'"
step "weak-agent không khai báo read-only-port mà vẫn mở (CVE-2025-46599, riêng của K3s)" 'cat /profiles/weak/agent.yaml'
practice "Phân tích 5 mục FAIL của weak-server" "Khắc phục kubelet weak-agent rồi hoàn nguyên" "CTF: Q1 Q2"
finish 03
