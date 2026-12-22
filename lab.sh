#!/usr/bin/env bash
# K3s Security Lab - điều khiển trên Linux (tương đương lab.ps1 trên Windows).
#   ./lab.sh up [weak|default|hardened|all] [--ha]
#   ./lab.sh lesson <1-6> [--auto]
#   ./lab.sh ctf <setup|list|submit ID FLAG|hint ID|score|clean>
#   ./lab.sh test | audit | status | toolbox | shell <node> | kubeconfig
#   ./lab.sh stop | down | reset [--force] | ha-off | vpn | nessus
set -eu
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1   # chỉ có tác dụng khi chạy bằng Git Bash trên Windows

CLUSTERS="weak default hardened"
declare -A API_PORT=([weak]=16443 [default]=26443 [hardened]=36443)
declare -A API_IP=([weak]=172.30.50.11 [default]=172.30.50.21 [hardened]=172.30.50.31)
ALL_PROFILES="--profile weak --profile default --profile hardened --profile ha --profile tools --profile vpn --profile nessus"

die()  { echo "LỖI: $*" >&2; exit 1; }
rand() { head -c 96 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-"$1"; }
dc()   { docker compose "$@"; }
running() { [ -n "$(docker ps --filter "name=^$1\$" --format '{{.Names}}')" ]; }

check_prereq() {
  command -v docker >/dev/null || die "chưa cài Docker"
  docker compose version >/dev/null 2>&1 || die "cần Docker Compose v2 (docker compose)"
  docker info >/dev/null 2>&1 || die "không kết nối được Docker daemon (thử sudo, hoặc thêm user vào nhóm docker)"
  [ "$(docker info --format '{{.CgroupVersion}}')" = 2 ] || die "cần cgroup v2"
}

init() {
  mkdir -p secrets/vpn reports kubeconfig/host kubeconfig/internal
  if [ ! -f .env ]; then
    ( umask 077
      printf 'K3S_TOKEN_WEAK=weak-%s\nK3S_TOKEN_DEFAULT=default-%s\nK3S_TOKEN_HARDENED=%s\nLAB_AUDITOR_PASSWORD=Au-%s\n' \
        "$(rand 24)" "$(rand 24)" "$(rand 40)" "$(rand 18)" > .env )
    echo "Đã sinh .env"
  fi
  if [ ! -f secrets/lab_key ]; then
    docker run --rm -v "$PWD/secrets:/s" alpine:3.22 sh -c \
      "apk add -q --no-cache openssh-keygen && ssh-keygen -q -t rsa -b 3072 -m PEM -N '' -C k3slab-auditor -f /s/lab_key && chown $(id -u):$(id -g) /s/lab_key /s/lab_key.pub"
    echo "Đã sinh khoá SSH secrets/lab_key"
  fi
}

profiles_for() {   # in ra các tham số --profile
  local t=$1 c out=""
  case $t in
    all) for c in $CLUSTERS; do out="$out --profile $c"; done ;;
    weak|default|hardened) out="--profile $t" ;;
    *) die "cụm không hợp lệ: $t (weak|default|hardened|all)" ;;
  esac
  echo "$out"
}

export_kubeconfig() {
  local c raw
  mkdir -p kubeconfig/host kubeconfig/internal
  for c in $CLUSTERS; do
    running "$c-server" || continue
    raw=$(docker exec "$c-server" cat /etc/rancher/k3s/k3s.yaml | sed -E "s/(name|cluster|user|current-context): default\$/\1: $c/") || continue
    ( umask 077
      echo "$raw" | sed "s#https://127.0.0.1:6443#https://127.0.0.1:${API_PORT[$c]}#" > "kubeconfig/host/$c.yaml"
      echo "$raw" | sed "s#https://127.0.0.1:6443#https://${API_IP[$c]}:6443#"      > "kubeconfig/internal/$c.yaml"
      if [ "$c" = hardened ] && running lab-apiserver-lb; then
        echo "$raw" | sed "s#https://127.0.0.1:6443#https://127.0.0.1:46443#"    > kubeconfig/host/hardened-ha.yaml
        echo "$raw" | sed "s#https://127.0.0.1:6443#https://172.30.50.30:6443#"  > kubeconfig/internal/hardened-ha.yaml
      fi )
    echo "kubeconfig: kubeconfig/host/$c.yaml"
  done
}

wait_healthy() {
  local names="" c n bad i
  for c in "$@"; do names="$names $c-server $c-agent"; done
  [ "$HA" = 1 ] && names="$names hardened-server2 hardened-server3"
  for i in $(seq 1 45); do
    bad=""
    for n in $names; do [ "$(docker inspect -f '{{.State.Health.Status}}' "$n")" = healthy ] || bad="$bad $n"; done
    [ -z "$bad" ] && { echo "Tất cả node healthy:$names"; return 0; }
    echo "Đang chờ:$bad"; sleep 10
  done
  die "quá thời gian chờ. Xem log: docker exec <node> journalctl -u k3s -u k3s-agent -n 50"
}

up() {
  local t=${1:-all} list
  check_prereq; init
  if { [ "$t" = all ] || [ "$t" = hardened ]; } && [ "$HA" = 0 ] && [ -n "$(docker volume ls -q --filter name=k3slab_hardened-server2-k3s)" ]; then
    echo "CẢNH BÁO: cụm hardened đang ở chế độ HA -> tự bật --ha. Muốn tắt: ./lab.sh ha-off"; HA=1
  fi
  local p; p=$(profiles_for "$t")
  if [ "$HA" = 1 ]; then
    case $t in all|hardened) p="$p --profile ha" ;; *) die "--ha chỉ áp dụng cho hardened" ;; esac
  fi
  # shellcheck disable=SC2086
  dc $p up -d --build
  list=$t; [ "$t" = all ] && list=$CLUSTERS
  # shellcheck disable=SC2086
  wait_healthy $list
  export_kubeconfig
}

toolbox_run() {   # chạy lệnh trong toolbox, có TTY nếu đang ở terminal
  local tty=""; [ -t 0 ] && [ -t 1 ] && tty="-it"
  # shellcheck disable=SC2086
  docker exec $tty lab-toolbox "$@"
}

lesson() {
  local n=${1:-} auto=${2:-}
  if [ -z "$n" ]; then
    local f; for f in scripts/toolbox/lessons/bai-*.sh; do sed -n 's/^title "\(.*\)"$/  \1/p' "$f"; done; return
  fi
  local f; f=$(printf 'scripts/toolbox/lessons/bai-%02d.sh' "$((10#$n))")
  [ -f "$f" ] || die "không có bài $n"
  # khởi chạy đúng các cụm bài học cần
  local need c missing=0
  need=$(sed -n 's/^# NEED: //p' "$f")
  for c in $need; do running "$c-server" || missing=1; done
  running lab-toolbox || missing=1
  if [ $missing = 1 ]; then echo "Khởi chạy cụm cho bài $n: $need"; for c in $need; do up "$c"; done; else export_kubeconfig >/dev/null; fi
  # shellcheck disable=SC2086
  if [ "$auto" = --auto ]; then toolbox_run bash /lab/lesson.sh "$n" --auto; else toolbox_run bash /lab/lesson.sh "$n"; fi
}

host_test() {
  local c fail=0
  export_kubeconfig >/dev/null
  echo "== Kiểm tra phía máy chủ"
  for c in $CLUSTERS; do
    running "$c-server" || continue
    if (exec 3<>"/dev/tcp/127.0.0.1/${API_PORT[$c]}") 2>/dev/null; then echo "  [PASS] API cụm $c mở tại 127.0.0.1:${API_PORT[$c]}"
    else echo "  [FAIL] không kết nối được 127.0.0.1:${API_PORT[$c]}"; fail=1; fi
  done
  if docker ps --filter label=com.docker.compose.project=k3slab --format '{{.Names}} {{.Ports}}' | grep -qE '0\.0\.0\.0|\[::\]'; then
    echo "  [FAIL] có cổng của lab publish ra ngoài 127.0.0.1"; fail=1
  else echo "  [PASS] không cổng nào publish ra ngoài 127.0.0.1"; fi
  toolbox_run bash /lab/test-lab.sh || fail=1
  return $fail
}

HA=0; FORCE=0; ARGS=()
for a in "$@"; do
  case $a in --ha) HA=1 ;; --force) FORCE=1 ;; *) ARGS+=("$a") ;; esac
done
set -- "${ARGS[@]:-help}"
action=$1; shift || true

case $action in
  init)   check_prereq; init ;;
  build)  check_prereq; init; dc $(profiles_for "${1:-all}") --profile tools build ;;
  up)     up "${1:-all}" ;;
  stop)   dc $ALL_PROFILES stop ;;
  down)   dc $ALL_PROFILES down ;;
  reset)
    if [ $FORCE = 0 ]; then
      read -rp 'XOÁ toàn bộ container và dữ liệu cụm của lab? gõ YES: ' a; [ "$a" = YES ] || { echo "Đã huỷ."; exit 0; }
    fi
    init
    dc $ALL_PROFILES down -v --remove-orphans
    rm -f kubeconfig/host/*.yaml kubeconfig/internal/*.yaml ;;
  status)
    docker ps -a --filter label=com.docker.compose.project=k3slab --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
    for c in $CLUSTERS; do
      running "$c-server" || continue
      echo; echo "== Cụm $c"; docker exec "$c-server" k3s kubectl get nodes -o wide; docker exec "$c-server" k3s kubectl get pods -A
    done ;;
  kubeconfig) export_kubeconfig ;;
  toolbox) toolbox_run bash ;;
  shell)  [ -n "${1:-}" ] || die "chỉ định node, ví dụ: ./lab.sh shell weak-server"; docker exec -it "$1" bash ;;
  lesson) lesson "$@" ;;
  ctf)    export_kubeconfig >/dev/null; toolbox_run bash /lab/ctf.sh "$@" ;;
  test)   host_test ;;
  audit)  export_kubeconfig >/dev/null; toolbox_run bash /lab/audit-all.sh ;;
  ha-off)
    docker exec hardened-server k3s kubectl delete node hardened-server2 hardened-server3 || die "cụm hardened phải đang chạy đủ quorum"
    sleep 15
    docker rm -f hardened-server2 hardened-server3 lab-apiserver-lb || true
    docker volume rm k3slab_hardened-server2-k3s k3slab_hardened-server2-kubelet k3slab_hardened-server3-k3s k3slab_hardened-server3-kubelet || true
    rm -f kubeconfig/host/hardened-ha.yaml kubeconfig/internal/hardened-ha.yaml ;;
  vpn)
    init; dc --profile vpn up -d --build vpn
    echo "File client WireGuard: secrets/vpn/windows-client.conf (dùng được cả trên Linux bằng wg-quick)" ;;
  nessus)
    init; dc --profile nessus up -d nessus
    echo "Nessus trong lab: https://127.0.0.1:18834 (cần activation code)" ;;
  *) sed -n '2,7p' "$0" ;;
esac
