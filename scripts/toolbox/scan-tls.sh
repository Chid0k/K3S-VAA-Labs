#!/bin/bash
# Đánh giá TLS của API server và kubelet bằng testssl.sh
. /lab/lib.sh
OUT=$(report_dir tls)
for c in $CLUSTERS; do
  node_up "$c-server" || continue
  for p in 6443 10250; do
    echo "== $c :$p"
    testssl.sh --quiet --color 0 --warnings off --openssl-timeout 5 -p -s -S --jsonfile "$OUT/$c-$p.json" "${NODE_IP[$c-server]}:$p" > "$OUT/$c-$p.txt" 2>&1
    grep -E "^ *(SSLv[23]|TLS 1(\.[123])? |NULL ciphers|Anonymous|Export|LOW|Triple DES|Obsoleted|Strong|Forward|Chain of trust|Certificate Validity)" "$OUT/$c-$p.txt"
  done
done
echo "Báo cáo: $OUT"
