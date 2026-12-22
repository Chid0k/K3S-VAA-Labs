#!/bin/bash
# NEED: weak default hardened
. /lab/guide.sh
title "Bài 6 - Đánh giá lỗ hổng và đọc báo cáo"
need weak default hardened
goal "Quét image và thành phần đóng gói của K3s" "Chuẩn bị Nessus và đọc báo cáo"
info "PHẦN A - Trivy"
step "Phiên bản K3s quyết định phiên bản mọi thành phần đóng gói" 'for c in weak default; do echo "== $c: $(kc $c get nodes -o jsonpath="{.items[0].status.nodeInfo.kubeletVersion}")"; kc $c -n kube-system get deploy -o jsonpath="{range .items[*]}{.spec.template.spec.containers[0].image}{\"\n\"}{end}"; done'
step "Chỉ CVE Critical đã có bản vá" 'trivy image --quiet --severity CRITICAL --ignore-unfixed --scanners vuln nginx:1.21.0 | head -30'
step "Tổng hợp từ JSON" 'trivy image --quiet --severity HIGH,CRITICAL --scanners vuln --format json -o /tmp/n.json nginx:1.21.0; jq -r "[.Results[].Vulnerabilities[]?] | \"tong=\(length) co_ban_va=\([.[]|select(.FixedVersion!=null and .FixedVersion!=\"\")]|length)\"" /tmp/n.json; jq -r ".Metadata.OS | \"\(.Family) \(.Name) het_ho_tro=\(.EOSL)\"" /tmp/n.json'
step "Sinh SBOM" 'trivy image --quiet --format cyclonedx -o /reports/sbom-nginx.json nginx:1.27-alpine && jq ".components | length" /reports/sbom-nginx.json'
step "Registry trả lời không cần xác thực" 'curl -s http://172.30.50.5:5000/v2/_catalog | head -c 300; echo'
info "PHẦN B - Nessus và báo cáo"
step "Tài khoản quét đăng nhập được và có sudo" 'for n in $(running_nodes); do echo "$n: uid=$(nssh $n "sudo -n id -u")"; done'
step "Đích cần quét và cổng đang mở" 'bash /lab/scan-network.sh >/dev/null && grep -E "^[0-9]+/tcp|report for" $(ls -td /reports/*/network | head -1)/nmap.txt | head -25'
step "Đọc báo cáo mẫu (dữ liệu tự tạo)" 'python3 /lab/read-nessus.py /nessus/sample/SAMPLE-synthetic.nessus'
step "Xuất CSV" 'python3 /lab/read-nessus.py /nessus/sample/SAMPLE-synthetic.nessus --csv /reports/findings.csv && head -3 /reports/findings.csv'
practice "Kế hoạch vá cho cụm weak" "Báo cáo 1 trang từ file mẫu" "CTF: Q4"
finish 06
