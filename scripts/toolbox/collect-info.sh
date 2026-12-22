#!/bin/bash
# Thu thập thông tin cụm theo 3 mức truy cập (chỉ ĐỌC, không thay đổi cụm).
#   collect-info.sh <weak|default|hardened> [unauth|api|host|all]
#   unauth : chỉ cần thấy được mạng, không có tài khoản
#   api    : có kubeconfig (mặc định: kubeconfig admin; đặt KCFG=<file> để dùng quyền thấp)
#   host   : có tài khoản SSH + sudo trên node
. /lab/lib.sh
c=${1:?"cách dùng: collect-info.sh <weak|default|hardened> [unauth|api|host|all]"}
level=${2:-all}
node_up "$c-server" || { echo "Cụm $c chưa chạy"; exit 1; }
OUT=$(report_dir "inventory/$c")
NODES="$c-server $c-agent"
save() { local f="$OUT/$1"; shift; { echo "\$ $*"; eval "$*" 2>&1; echo; } >>"$f"; }

unauth() {
  for n in $NODES; do
    ip=${NODE_IP[$n]}
    save unauth-ports.txt "nmap -Pn -sT --open -p 22,80,443,2379,2380,6443,10249,10250,10255,10256,10257,10259,30000-32767 $ip"
    save unauth-http.txt "curl -sk -m 5 -o /dev/null -w '$n API /version -> %{http_code}\n' https://$ip:6443/version"
    # dấu vân tay riêng của K3s (supervisor dùng chung cổng 6443)
    save unauth-k3s.txt "curl -sk -m 5 -w '  <- $n /ping %{http_code}\n' https://$ip:6443/ping"
    save unauth-k3s.txt "curl -sk -m 5 -o /dev/null -w '$n /cacerts -> %{http_code}\n' https://$ip:6443/cacerts"
    save unauth-http.txt "curl -sk -m 5 -o /dev/null -w '$n kubelet 10250 /pods -> %{http_code}\n' https://$ip:10250/pods"
    save unauth-http.txt "curl -s  -m 5 -o /dev/null -w '$n kubelet 10255 /pods -> %{http_code}\n' http://$ip:10255/pods"
    for p in 6443 10250; do
      save unauth-tls.txt "echo '# $n:$p'; timeout 6 openssl s_client -connect $ip:$p </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -enddate -ext subjectAltName"
    done
    save unauth-ssh.txt "ssh-keyscan -T 5 -t ed25519 $ip 2>&1 | head -3"
  done
}

api() {
  local K="kubectl --kubeconfig ${KCFG:-/kube/internal/$c.yaml} --request-timeout=20s"
  save api-whoami.txt     "$K auth whoami; $K auth can-i --list"
  save api-version.txt    "$K version"
  save api-nodes.txt      "$K get nodes -o wide"
  save api-namespaces.txt "$K get ns --show-labels"
  save api-workloads.txt  "$K get deploy,ds,sts,job,cronjob -A -o wide"
  save api-images.txt     "$K get pods -A -o json | jq -r '.items[].spec.containers[].image' | sort | uniq -c"
  save api-network.txt    "$K get svc,ingress,netpol -A -o wide"
  save api-rbac.txt       "$K get clusterrolebindings -o wide; $K get rolebindings -A -o wide"
  # chỉ TÊN và loại, không đọc nội dung Secret
  save api-config.txt     "$K get secrets,configmaps -A"
  save api-storage.txt    "$K get sc,pv,pvc -A"
  save api-crd.txt        "$K get crd -o name"
}

host() {
  for n in $NODES; do
    f="host-$n.txt"
    for cmd in 'cat /etc/os-release | head -3' 'uname -r' 'k3s --version' \
               'sudo cat /etc/rancher/k3s/config.yaml | sed -E "s/^(token: ).*/\1<da-che>/"' \
               'sudo ss -lntup' 'systemctl list-units --type=service --state=running --no-legend' \
               'getent passwd | awk -F: "\$7 ~ /sh$/ {print \$1, \$3, \$7}"' 'getent group sudo' \
               'sudo sshd -T | grep -E "^(permitrootlogin|passwordauthentication|ciphers|macs) "' \
               'sudo find /etc/rancher /var/lib/rancher/k3s/server /var/lib/rancher/k3s/server/cred /var/lib/rancher/k3s/agent -maxdepth 1 -type f -printf "%m %u:%g %p\n"' \
               'sudo k3s crictl images 2>/dev/null' \
               'dpkg-query -W -f="\${Package} \${Version}\n" openssh-server openssl systemd'; do
      echo "\$ $cmd" >>"$OUT/$f"; nssh "$n" "$cmd" >>"$OUT/$f"; echo >>"$OUT/$f"
    done
  done
}

case $level in
  unauth) unauth ;;  api) api ;;  host) host ;;  all) unauth; api; host ;;
  *) echo "mức không hợp lệ: $level"; exit 1 ;;
esac
echo "Kết quả: $OUT"; ls "$OUT"
