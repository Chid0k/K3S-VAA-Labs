# Khung cho script bài học. Mỗi bài: title, need, goal, step..., practice, finish.
. /lab/lib.sh
AUTO=${AUTO:-0}; NSTEP=0; NERR=0
B=$'\033[1m'; C=$'\033[36m'; Y=$'\033[33m'; R=$'\033[0m'

title() { printf '\n%s==================== %s ====================%s\n' "$B" "$1" "$R"; }
need()  { local c; for c in "$@"; do cluster_up "$c" || { echo "Cụm '$c' chưa chạy. Trên máy chủ: lab.ps1 up $c  (hoặc ./lab.sh up $c)"; exit 1; }; done; }
goal()  { printf '\n%sMỤC TIÊU%s\n' "$B" "$R"; printf '  - %s\n' "$@"; }
info()  { printf '\n%s%s%s\n' "$C" "$1" "$R"; }
step()  {   # step "giải thích" 'lệnh'
  local a; NSTEP=$((NSTEP+1))
  printf '\n%s[Bước %d] %s%s\n%s  $ %s%s\n' "$B" "$NSTEP" "$1" "$R" "$Y" "$2" "$R"
  if [ "$AUTO" != 1 ]; then
    read -rp "  Enter = chạy | s = bỏ qua | q = thoát > " a </dev/tty
    case $a in q) exit 0 ;; s) return 0 ;; esac
  fi
  eval "$2" || { echo "  !! lệnh trả mã lỗi $?"; NERR=$((NERR+1)); }
}
practice() { printf '\n%sLUYỆN TẬP%s\n' "$B" "$R"; printf '  - %s\n' "$@"; }
finish() {  # finish <số bài>
  printf '\nTài liệu: docs/lessons/%s*.md   Đáp án: docs/dap-an/%s.md\n' "$1" "$1"
  echo "Đã chạy $NSTEP bước, lỗi: $NERR"
  [ "$NERR" -eq 0 ]
}
