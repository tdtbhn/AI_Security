# Toolchain CMake để build ONNX Runtime và TensorFlow Lite cho router OpenWrt (aarch64, musl).
# Makefile gọi file này (make onnx, make tflite) và truyền TOOLCHAIN_DIR, STAGING_DIR qua biến môi trường.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

set(_bin "$ENV{TOOLCHAIN_DIR}/bin/aarch64-openwrt-linux-musl")
set(CMAKE_C_COMPILER "${_bin}-gcc")
set(CMAKE_CXX_COMPILER "${_bin}-g++")
set(CMAKE_ASM_COMPILER "${_bin}-gcc")

# -mtune chứ không phải -mcpu: XNNPACK và ONNX Runtime biên dịch từng file với -march riêng (dotprod, fp16...) rồi chọn lúc
# chạy theo CPU; -mcpu sẽ xung đột với các -march đó.
# Mỗi hàm một section để lúc link (--gc-sections) bỏ được phần không dùng.
set(_flags "-mtune=cortex-a53 -ffunction-sections -fdata-sections")
# release_version.h cần các macro mà Bazel tự truyền vào, CMake của TFLite thì không (tensorflow/tf_version.bzl).
set(_tf_version "-DTF_MAJOR_VERSION=2 -DTF_MINOR_VERSION=20 -DTF_PATCH_VERSION=0 -DTF_VERSION_SUFFIX='\"\"'")
# musl không có strtoll_l, strtoull_l mà header flatbuffers dùng trên Linux.
# cmake/musl: header mà musl không có.
set(_musl "-DFLATBUFFERS_LOCALE_INDEPENDENT=0 -isystem ${CMAKE_CURRENT_LIST_DIR}/musl")
set(CMAKE_C_FLAGS_INIT "${_flags}")
set(CMAKE_CXX_FLAGS_INIT "${_flags} ${_tf_version} ${_musl}")

# Chỉ tìm thư viện, header của router; chương trình chạy lúc build (flatc) thì lấy từ máy tính.
set(CMAKE_FIND_ROOT_PATH "$ENV{STAGING_DIR}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
