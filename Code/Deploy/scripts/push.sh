#!/bin/bash
# Build rồi chép chương trình lên router. Chỉ hỏi mật khẩu router một lần.
#   scripts/push.sh                     router mặc định: root@192.168.1.1
#   scripts/push.sh root@192.168.1.2    router khác
set -euo pipefail
cd "$(dirname "$0")/.."

ROUTER=${1:-root@192.168.1.1}
BIN=build/iot_guard
DEST=/tmp/iot_guard  # /tmp nằm trong RAM: router khởi động lại thì phải chép lại

scripts/build.sh

echo "Đang chép lên $ROUTER:$DEST"
SUM=$(md5sum <"$BIN" | cut -d' ' -f1)
# Ghi ra file tạm, đúng md5 mới thay bản cũ: đứt mạng giữa chừng thì bản cũ trên router vẫn nguyên.
ssh "$ROUTER" "
trap 'rm -f $DEST.new' EXIT
cat >$DEST.new || exit 1
[ \"\$(md5sum <$DEST.new | cut -d' ' -f1)\" = $SUM ] || { echo 'File trên router không khớp, giữ nguyên bản cũ' >&2; exit 1; }
chmod +x $DEST.new && mv $DEST.new $DEST || exit 1
if pidof ${DEST##*/} >/dev/null; then echo 'Chú ý: bản cũ vẫn đang chạy, hãy dừng rồi chạy lại để dùng bản mới'; fi
" <"$BIN"

echo "Xong. Chạy bằng lệnh:"
echo "  ssh -t $ROUTER $DEST"
