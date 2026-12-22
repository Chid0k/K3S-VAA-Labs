#!/bin/bash
# Khám phá mạng như một VA không xác thực: cổng mở, phiên bản dịch vụ.
. /lab/lib.sh
OUT=$(report_dir network)
TARGETS=""; for n in $(running_nodes); do TARGETS="$TARGETS ${NODE_IP[$n]}"; done
nc -z -w 2 172.30.50.5 5000 2>/dev/null && TARGETS="$TARGETS 172.30.50.5"
nmap -Pn -sT -sV --version-light -p 22,80,443,2379,2380,5000,6443,8472,9345,10010,10248,10249,10250,10255,10256,10257,10259,30000-30100 \
     --open $TARGETS -oN "$OUT/nmap.txt" -oX "$OUT/nmap.xml"
echo "Báo cáo: $OUT"
