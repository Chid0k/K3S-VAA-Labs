# Thư viện dùng chung cho các script chạy trong toolbox
export LC_ALL=C.UTF-8
BENCH=k3s-cis-1.11
CLUSTERS="weak default hardened"
declare -A NODE_IP=(
  [weak-server]=172.30.50.11     [weak-agent]=172.30.50.12
  [default-server]=172.30.50.21  [default-agent]=172.30.50.22
  [hardened-server]=172.30.50.31 [hardened-agent]=172.30.50.32
  [hardened-server2]=172.30.50.33 [hardened-server3]=172.30.50.34
)
ALL_NODES="weak-server weak-agent default-server default-agent hardened-server hardened-agent hardened-server2 hardened-server3"

# khoá mount từ Windows có quyền 0777 -> ssh từ chối; sao ra bản 600
install -d -m 700 /root/.ssh
[ -f /secrets/lab_key ] && install -m 600 /secrets/lab_key /root/.ssh/lab_key

nssh() {   # nssh <node> <lệnh...>   : SSH bằng tài khoản auditor, giống Nessus credentialed scan
  local node=$1; shift
  ssh -n -i /root/.ssh/lab_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes "auditor@${NODE_IP[$node]}" "$@" 2>&1
}
node_up()      { nc -z -w 2 "${NODE_IP[$1]}" 22 >/dev/null 2>&1; }
cluster_up()   { node_up "$1-server" && [ -f "/kube/internal/$1.yaml" ]; }
running_nodes(){ local n; for n in $ALL_NODES; do node_up "$n" && echo "$n"; done; }
cluster_of()   { echo "${1%%-*}"; }
kc()           { local c=$1; shift; kubectl --kubeconfig "/kube/internal/$c.yaml" --request-timeout=20s "$@"; }
http_code()    { local c; c=$(curl -sk -m 4 -o /dev/null -w '%{http_code}' "$@" 2>/dev/null); echo "${c:-000}"; }
report_dir()   { local d="/reports/${REPORT_TS:-$(date +%Y%m%d-%H%M%S)}/$1"; mkdir -p "$d"; echo "$d"; }
# lệnh tắt trong shell toolbox
ctf()    { bash /lab/ctf.sh "$@"; }
lesson() { bash /lab/lesson.sh "$@"; }
