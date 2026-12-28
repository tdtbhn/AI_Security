cmake_minimum_required(VERSION 3.16)
project(iot_guard C CXX)

# Cấu trúc thư mục:
#   Model/       mô hình .onnx và .tflite
#   Data/        dữ liệu thử (pcap + conntrack của 5 phiên không dùng để train)
#   Incl/        header (.h)
#   src/         mã nguồn (.cpp)
#   build/       kết quả build: build/bin/iot_guard
#   thirdparty/  thư viện bên thứ 3 (mã nguồn TensorFlow v2.20.0, ONNX Runtime 1.23.2 dựng sẵn)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(IOTGUARD_DIR "${CMAKE_CURRENT_LIST_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

# Mã nguồn TensorFlow (v2.20.0, trùng bản đã dùng để convert .tflite)
set(TENSORFLOW_SOURCE_DIR "${IOTGUARD_DIR}/thirdparty/tensorflow" CACHE PATH
    "Thư mục chứa mã nguồn TensorFlow")

# TF 2.20: release_version.h cần các macro mà Bazel tự truyền vào, CMake của TFLite thì không.
# Giá trị lấy từ tensorflow/tf_version.bzl.
add_compile_definitions(TF_MAJOR_VERSION=2 TF_MINOR_VERSION=20 TF_PATCH_VERSION=0 [[TF_VERSION_SUFFIX=""]])

# TensorFlow Lite build bằng CMake chính thức của TF (tensorflow/lite/CMakeLists.txt).
# Khi cross-compile cho router MIPS: thêm -DTFLITE_ENABLE_XNNPACK=OFF.
add_subdirectory("${TENSORFLOW_SOURCE_DIR}/tensorflow/lite"
                 "${CMAKE_BINARY_DIR}/tensorflow-lite" EXCLUDE_FROM_ALL)

# ONNX Runtime: bản dựng sẵn cho máy đang build. Không có bản cho musl/MIPS, nên khi cross-compile phải tắt.
option(IOTGUARD_ONNX "Chạy được mô hình .onnx" ON)
if(IOTGUARD_ONNX)
  set(ONNXRUNTIME_DIR "${IOTGUARD_DIR}/thirdparty/onnxruntime" CACHE PATH "Thư mục đã giải nén của ONNX Runtime")
  find_library(ONNXRUNTIME_LIB onnxruntime PATHS "${ONNXRUNTIME_DIR}/lib" NO_DEFAULT_PATH)
  if(NOT ONNXRUNTIME_LIB)
    message(FATAL_ERROR "Không thấy ONNX Runtime trong ${ONNXRUNTIME_DIR}. "
                        "Tải theo mục 3 của README.md, hoặc thêm -DIOTGUARD_ONNX=OFF để chỉ dùng .tflite.")
  endif()
endif()

add_executable(iot_guard
  src/main.cpp
  src/types.cpp
  src/packet_parser.cpp
  src/features.cpp
  src/model.cpp
  src/model_tflite.cpp
  src/detector.cpp
  src/conntrack.cpp
  src/ct_log.cpp
  src/pthread_util.cpp
  src/file_follower.cpp
  src/pipeline.cpp
)
# Incl/ chứa header tên chung (features.h, types.h, model.h): dùng -iquote thay vì -I để chỉ
# #include "..." tìm vào đây, tránh che header hệ thống (glibc có <features.h>).
target_compile_options(iot_guard PRIVATE "SHELL:-iquote ${IOTGUARD_DIR}/Incl" -Wall -Wextra)
set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)
target_link_libraries(iot_guard PRIVATE tensorflow-lite Threads::Threads)
if(IOTGUARD_ONNX)
  target_sources(iot_guard PRIVATE src/model_onnx.cpp)
  target_compile_definitions(iot_guard PRIVATE IOTGUARD_ONNX)
  target_include_directories(iot_guard SYSTEM PRIVATE "${ONNXRUNTIME_DIR}/include")
  target_link_libraries(iot_guard PRIVATE "${ONNXRUNTIME_LIB}")
endif()
