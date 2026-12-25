#!/bin/bash
# Biên dịch chương trình cho router. Kết quả: build/iot_guard (một file, model đã nằm bên trong).
# Lần đầu tự tải và build TensorFlow Lite: cần Internet, mất khoảng 5 phút.
#   scripts/build.sh
set -euo pipefail
cd "$(dirname "$0")/.."

make -s tflite
make -s -j"$(nproc)" strip
echo "Build xong: $PWD/build/iot_guard ($(du -h build/iot_guard | cut -f1))"
