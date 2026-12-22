#!/bin/bash
# CTF "săn bằng chứng" trên lab: mọi thử thách giải bằng thao tác thu thập / đọc (audit), không cần khai thác.
#   ctf.sh setup            cài flag ngẫu nhiên vào các cụm đang chạy
#   ctf.sh list             danh sách thử thách
#   ctf.sh hint <ID>        gợi ý (bị trừ nửa điểm)
#   ctf.sh submit <ID> <đáp án>
#   ctf.sh score | clean
. /lab/lib.sh
D=/reports/ctf; mkdir -p $D; STATE=$D/flags.sha256; SOLVED=$D/solved; HINTED=$D/hinted
touch $SOLVED $HINTED

# ID|cụm|mức truy cập|điểm|đề bài|gợi ý
TASKS='U1|weak|unauth|10|Một trang trạng thái nội bộ đang mở NodePort. Nó tiết lộ nhiều hơn nội dung trang.|Quét dải 30000-32767 bằng nmap rồi xem HTTP header (curl -sI).
U2|default|unauth|10|Cổng NodePort dùng TLS. Thông tin tổ chức trong chứng chỉ có gì lạ?|openssl s_client -connect IP:PORT | openssl x509 -noout -subject
U3|weak|unauth|15|Không cần tài khoản, API server vẫn trả lời. Tìm bản sao lưu thông tin đăng nhập trong namespace ops.|GET https://IP:6443/api/v1/namespaces/ops/secrets ; giá trị Secret được mã base64.
U4|weak|unauth|15|Một job báo cáo để lộ ghi chú trong biến môi trường. Lấy mà không dùng API server.|Cổng read-only của kubelet: /pods
A1|default|auth-api|10|Kiểm kê tài sản: ghi chú của chủ sở hữu namespace shop.|kubectl get ns shop -o yaml (xem annotations)
A2|default|auth-api|15|Một ServiceAccount đọc được Secret toàn cụm mà không nên. Phiếu thay đổi nào cấp quyền đó?|Liệt kê ClusterRoleBinding, rồi xem rules của ClusterRole; đọc annotations của binding.
H1|weak|auth-host|10|Trên weak-agent có tài liệu bàn giao mà ai cũng đọc được.|sudo find / -xdev -type f -perm -004 -newer /etc/lab-release -path "/var/*"
H2|default|auth-host|10|Một tác vụ sao lưu ghi bí mật vào log hệ thống của default-server.|journalctl -t backup-job
H3|hardened|auth-host|20|Ai đó tạo rồi xoá ConfigMap shop/debug-notes. Công cụ họ dùng tự xưng là gì?|audit.log là JSON từng dòng: lọc objectRef.name và verb=="delete", xem userAgent.
H4|default|auth-host|20|Secret kube-system/legacy-db bị cấm đọc qua API. Chứng minh rủi ro khi KHÔNG mã hoá at-rest.|Datastore SQLite ở /var/lib/rancher/k3s/server/db/ ; dùng grep -a.
Q1|weak|auth-host|10|kube-bench (k3s-cis-1.11) trên weak-server có bao nhiêu mục FAIL?|audit-kube-bench.sh weak-server
Q2|default|auth-host|10|Trên default-agent mục nào FAIL? (các ID cách nhau dấu phẩy)|audit-kube-bench.sh default-agent
Q3|default|auth-host|10|Theo tiêu chuẩn riêng mycorp-1.0, default-server FAIL mấy mục?|kube-bench --config-dir /opt/lab/profiles/common/kube-bench --benchmark mycorp-1.0
Q4|-|report|10|Trong báo cáo mẫu SAMPLE-synthetic.nessus có bao nhiêu phát hiện mức Critical?|python3 /lab/read-nessus.py /nessus/sample/SAMPLE-synthetic.nessus
Q5|weak|unauth|10|Phiên bản đầy đủ (gitVersion) mà API server cụm weak công bố cho người chưa xác thực?|GET /version'

task() { grep "^$1|" <<<"$TASKS"; }
h()    { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
# state: ID  sha256(flag)  bản-che (chỉ lộ 2 ký tự đầu và 2 ký tự cuối của phần ngẫu nhiên); không lưu flag thật
newflag() {
  local hex f; hex=$(openssl rand -hex 6); f="FLAG{$1_$hex}"
  sed -i "/^$1 /d" $STATE
  echo "$1 $(h "$f") FLAG{$1_${hex:0:2}********${hex:10:2}}" >>$STATE
  printf '%s' "$f"
}
redacted() { awk -v i="$1" '$1==i{print $3}' $STATE 2>/dev/null; }
akc()  { kc "$@" >/dev/null 2>&1; }

mk_auditor() {   # tài khoản chỉ đọc, KHÔNG đọc Secret -> mô phỏng auditor được cấp quyền tối thiểu
  local c=$1
  kc $c apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Namespace
metadata: {name: lab-audit}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: auditor, namespace: lab-audit}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: lab-auditor-readonly}
rules:
  - apiGroups: [""]
    resources: [namespaces, nodes, pods, services, endpoints, configmaps, serviceaccounts, persistentvolumes, persistentvolumeclaims, events, resourcequotas, limitranges]
    verbs: [get, list]
  - apiGroups: [apps, batch, networking.k8s.io, rbac.authorization.k8s.io, storage.k8s.io, apiextensions.k8s.io, policy]
    resources: ["*"]
    verbs: [get, list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: lab-auditor-readonly}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: lab-auditor-readonly}
subjects: [{kind: ServiceAccount, name: auditor, namespace: lab-audit}]
YAML
  local tok; tok=$(kc $c -n lab-audit create token auditor --duration=720h)
  local f=$D/auditor-$c.yaml
  rm -f $f
  kubectl --kubeconfig $f config set-cluster $c --server="https://${NODE_IP[$c-server]}:6443" \
    --certificate-authority=<(kubectl --kubeconfig /kube/internal/$c.yaml config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d) --embed-certs=true >/dev/null
  kubectl --kubeconfig $f config set-credentials auditor --token="$tok" >/dev/null
  kubectl --kubeconfig $f config set-context $c --cluster=$c --user=auditor >/dev/null
  kubectl --kubeconfig $f config use-context $c >/dev/null
}

setup_weak() {
  local f1 f3 f4 f7
  f1=$(newflag U1); f3=$(newflag U3); f4=$(newflag U4); f7=$(newflag H1)
  kc weak apply -f - >/dev/null <<YAML
apiVersion: v1
kind: ConfigMap
metadata: {name: status-conf, namespace: shop, labels: {lab: ctf}}
data:
  default.conf: |
    server { listen 80; location / { add_header X-Build-Token "$f1"; default_type text/plain; return 200 "status: ok\n"; } }
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: status-page, namespace: shop, labels: {lab: ctf}}
spec:
  selector: {matchLabels: {app: status-page}}
  template:
    metadata: {labels: {app: status-page}, annotations: {rev: "$(date +%s)"}}
    spec:
      containers:
        - name: web
          image: nginx:1.27-alpine
          volumeMounts: [{name: c, mountPath: /etc/nginx/conf.d}]
      volumes: [{name: c, configMap: {name: status-conf}}]
---
apiVersion: v1
kind: Service
metadata: {name: status-page, namespace: shop, labels: {lab: ctf}}
spec: {type: NodePort, selector: {app: status-page}, ports: [{port: 80, nodePort: 30090}]}
---
apiVersion: v1
kind: Secret
metadata: {name: backup-credentials, namespace: ops, labels: {lab: ctf}}
stringData: {user: backup, note: "$f3"}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: report-job, namespace: ops, labels: {lab: ctf}}
spec:
  selector: {matchLabels: {app: report-job}}
  template:
    metadata: {labels: {app: report-job}}
    spec:
      containers:
        - name: job
          image: busybox:1.37
          command: [sleep, infinity]
          env: [{name: RUNTIME_NOTE, value: "$f4"}]
YAML
  nssh weak-agent "printf 'Ban giao van hanh\nma truy cap tam: %s\n' '$f7' | sudo tee /var/backups/ops-handover.txt >/dev/null; sudo chmod 644 /var/backups/ops-handover.txt"
}

setup_default() {
  local f2 a1 a2 h2 h4 tmp
  f2=$(newflag U2); a1=$(newflag A1); a2=$(newflag A2); h2=$(newflag H2); h4=$(newflag H4)
  tmp=$(mktemp -d)
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout $tmp/k -out $tmp/c \
    -subj "/O=$f2/CN=portal.default.lab" -addext "subjectAltName=DNS:portal.default.lab" >/dev/null 2>&1
  kc default -n shop delete secret portal-tls --ignore-not-found >/dev/null
  akc default -n shop create secret tls portal-tls --cert=$tmp/c --key=$tmp/k
  rm -rf $tmp
  akc default annotate ns shop --overwrite "owner-note=$a1"
  kc default apply -f - >/dev/null <<YAML
apiVersion: v1
kind: ConfigMap
metadata: {name: portal-conf, namespace: shop, labels: {lab: ctf}}
data:
  default.conf: |
    server { listen 443 ssl; ssl_certificate /tls/tls.crt; ssl_certificate_key /tls/tls.key; location / { return 200 "portal\n"; } }
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: portal, namespace: shop, labels: {lab: ctf}}
spec:
  selector: {matchLabels: {app: portal}}
  template:
    metadata: {labels: {app: portal}, annotations: {rev: "$(date +%s)"}}
    spec:
      containers:
        - name: web
          image: nginx:1.27-alpine
          volumeMounts: [{name: c, mountPath: /etc/nginx/conf.d}, {name: t, mountPath: /tls}]
      volumes: [{name: c, configMap: {name: portal-conf}}, {name: t, secret: {secretName: portal-tls}}]
---
apiVersion: v1
kind: Service
metadata: {name: portal, namespace: shop, labels: {lab: ctf}}
spec: {type: NodePort, selector: {app: portal}, ports: [{port: 443, nodePort: 30443}]}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: report-bot, namespace: shop, labels: {lab: ctf}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: report-reader, labels: {lab: ctf}}
rules: [{apiGroups: [""], resources: [secrets], verbs: [get, list]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: report-reader, labels: {lab: ctf}, annotations: {change-ticket: "$a2"}}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: report-reader}
subjects: [{kind: ServiceAccount, name: report-bot, namespace: shop}]
---
apiVersion: v1
kind: Secret
metadata: {name: legacy-db, namespace: kube-system, labels: {lab: ctf}}
stringData: {password: "$h4"}
YAML
  nssh default-server "sudo logger -t backup-job 'ket noi kho sao luu voi token=$h2'"
}

setup_hardened() {
  local h3 tmp k api
  h3=$(newflag H3); tmp=$(mktemp -d); k=/kube/internal/hardened.yaml
  for x in certificate-authority-data:ca client-certificate-data:crt client-key-data:key; do
    grep "${x%:*}" $k | awk '{print $2}' | base64 -d > $tmp/${x#*:}
  done
  api="https://${NODE_IP[hardened-server]}:6443/api/v1/namespaces/shop/configmaps"
  local C="curl -s -o /dev/null --cacert $tmp/ca --cert $tmp/crt --key $tmp/key"
  $C -X DELETE "$api/debug-notes"
  $C -A "$h3" -H 'Content-Type: application/json' -X POST "$api" -d '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"debug-notes"},"data":{"a":"b"}}'
  $C -A "$h3" -X DELETE "$api/debug-notes"
  rm -rf $tmp
}

case ${1:-list} in
  setup)
    touch $STATE; : >$SOLVED; : >$HINTED
    for c in $CLUSTERS; do
      cluster_up $c || { echo "bỏ qua cụm $c (chưa chạy)"; continue; }
      echo "cài thử thách cho cụm $c ..."
      mk_auditor $c; setup_$c
    done
    echo "Xong. Kubeconfig quyền thấp: reports/ctf/auditor-<cụm>.yaml   |   Đề bài: ctf.sh list" ;;
  list)
    printf '%-4s %-9s %-10s %-5s %-3s %-22s %s\n' ID CỤM TRUY-CẬP ĐIỂM OK "FLAG (đã che)" "ĐỀ BÀI"
    while IFS='|' read -r id c lv pt q _; do
      case $id in Q*) r="(trả lời câu hỏi)" ;; *) r=$(redacted $id); r=${r:-"(chạy setup)"} ;; esac
      printf '%-4s %-9s %-10s %-5s %-3s %-22s %s\n' "$id" "$c" "$lv" "$pt" "$(grep -qx "$id" $SOLVED && echo '✔')" "$r" "$q"
    done <<<"$TASKS" ;;
  hint)
    t=$(task "$2") || { echo "không có ID $2"; exit 1; }
    grep -qx "$2" $HINTED || echo "$2" >>$HINTED
    echo "Gợi ý $2: ${t##*|}" ;;
  submit)
    id=$2; ans=$3
    task "$id" >/dev/null || { echo "không có ID $id"; exit 1; }
    ok=1
    case $id in
      Q1|Q2) n=weak-server; T=""; [ $id = Q2 ] && { n=default-agent; T="--targets node"; }
             j=$(nssh $n "sudo kube-bench run --config-dir /etc/kube-bench/cfg --benchmark $BENCH $T --json 2>/dev/null")
             if [ $id = Q1 ]; then real=$(jq .Totals.total_fail <<<"$j"); else real=$(jq -r '[.Controls[].tests[].results[]|select(.status=="FAIL").test_number]|sort|join(",")' <<<"$j")
               ans=$(tr -d ' ' <<<"$ans" | tr ',' '\n' | sort | paste -sd,); fi ;;
      Q3) real=$(nssh default-server "sudo kube-bench run --config-dir /opt/lab/profiles/common/kube-bench --benchmark mycorp-1.0 --targets node --json 2>/dev/null" | jq .Totals.total_fail) ;;
      Q4) real=$(python3 /lab/read-nessus.py /nessus/sample/SAMPLE-synthetic.nessus --count Critical) ;;
      Q5) real=$(curl -sk -m 5 "https://${NODE_IP[weak-server]}:6443/version" | jq -r .gitVersion) ;;
      *)  if [ -n "$(awk -v i="$id" -v x="$(h "$ans")" '$1==i && $2==x' $STATE 2>/dev/null)" ]; then ok=0; fi; real= ;;
    esac
    [ -n "$real" ] && [ "$ans" = "$real" ] && ok=0
    if [ $ok = 0 ]; then grep -qx "$id" $SOLVED || echo "$id" >>$SOLVED; echo "ĐÚNG  ($id) $(redacted $id)"
    else r=$(redacted $id); echo "SAI  ($id)${r:+  - flag cần tìm có dạng $r}"; exit 1; fi ;;
  score)
    got=0; total=0
    while IFS='|' read -r id _ _ pt _ _; do
      total=$((total+pt))
      grep -qx "$id" $SOLVED || continue
      if grep -qx "$id" $HINTED; then got=$((got+pt/2)); else got=$((got+pt)); fi
    done <<<"$TASKS"
    echo "Điểm: $got / $total   (đã giải: $(wc -l <$SOLVED))" ;;
  clean)
    for c in $CLUSTERS; do
      cluster_up $c || continue
      kc $c delete deploy,svc,cm,secret,sa,clusterrole,clusterrolebinding -A -l lab=ctf --ignore-not-found >/dev/null 2>&1
      akc $c delete ns lab-audit --ignore-not-found
      akc $c delete clusterrole,clusterrolebinding lab-auditor-readonly --ignore-not-found
    done
    cluster_up default && { akc default annotate ns shop owner-note-; akc default -n shop delete secret portal-tls --ignore-not-found; }
    node_up weak-agent && nssh weak-agent 'sudo rm -f /var/backups/ops-handover.txt'
    rm -rf $D; echo "Đã gỡ (log journal và audit.log vẫn còn bản ghi cũ)" ;;
  *) echo "lệnh: setup | list | hint <ID> | submit <ID> <đáp án> | score | clean" ;;
esac
