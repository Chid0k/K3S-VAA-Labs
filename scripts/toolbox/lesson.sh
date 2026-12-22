#!/bin/bash
# Chạy bài học có hướng dẫn từng bước.   lesson.sh <1-6> [--auto]
dir=/lab/lessons
if [ -z "${1:-}" ]; then
  echo "Cách dùng: lesson.sh <số bài> [--auto]"; for f in $dir/bai-*.sh; do sed -n "s/^title \"\(.*\)\"$/  \1/p" "$f"; done; exit 0
fi
n=$(printf '%02d' "$((10#$1))" 2>/dev/null)
f=$dir/bai-$n.sh
[ -f "$f" ] || { echo "Không có bài $1"; exit 1; }
[ "${2:-}" = "--auto" ] && export AUTO=1
exec bash "$f"
