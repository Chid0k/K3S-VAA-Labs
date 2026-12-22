#!/bin/bash
# NEED: default hardened
. /lab/guide.sh
title "Bài 1 - K3s khác K8s ở đâu (góc nhìn security)"
need default hardened
goal "Chỉ ra khác biệt K3s / K8s ảnh hưởng tới thu thập thông tin và audit"
info "PHẦN A - Nhận diện K3s từ bên ngoài"
step "Endpoint riêng của K3s trả lời không cần xác thực (kể cả cụm hardened)" 'for ip in 172.30.50.21 172.30.50.31; do echo "$ip ping=$(curl -sk -m5 https://$ip:6443/ping) cacerts=$(http_code https://$ip:6443/cacerts) version=$(http_code https://$ip:6443/version)"; done'
step "Tên CA tiết lộ bản phân phối" 'curl -sk -m5 https://172.30.50.21:6443/cacerts | openssl x509 -noout -subject -enddate'
info "PHẦN B - Bên trong node"
step "Không có static pod hay /etc/kubernetes" "nssh default-server 'ls /etc/kubernetes/manifests 2>&1 || true'"
step "Không có tiến trình kube-apiserver riêng: tất cả trong k3s-server" "nssh default-server 'ps -eo pid,comm,args | grep -E \"k3s|containerd|kube-\" | grep -vE \"grep|shim\" | cut -c1-90'"
step "Cổng lắng nghe" "nssh default-server 'sudo ss -lntup'"
step "Thư mục dữ liệu của K3s" "nssh default-server 'sudo ls -l /var/lib/rancher/k3s/server /var/lib/rancher/k3s/server/manifests'"
step "Token: node-token và agent-token chỉ là symlink tới server token" "nssh default-server 'sudo ls -l /var/lib/rancher/k3s/server/ | grep token'"
step "Tham số control plane nằm trong journal, không nằm trong manifest" "nssh default-server 'sudo journalctl -u k3s | grep \"Running kube-apiserver\" | tail -1' | tr ' ' '\n' | grep -E 'anonymous|authorization|admission|profiling'"
step "Thành phần đóng gói sẵn được cài bằng Helm controller" 'kc default get helmcharts -A; kc default -n kube-system get deploy,ds'
step "Hạn chứng chỉ" "nssh default-server 'sudo k3s certificate check 2>&1 | head -6 | cut -c1-170'"
practice "Lập bảng kiểm kê tài sản cụm default" "Trả lời câu hỏi ở mục 5 của docs/lessons/01"
finish 01
