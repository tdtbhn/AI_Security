cmake_minimum_required(VERSION 3.16)
project(iot_guard C CXX)

# Cấu trúc thư mục:
#   Model/       mô hình .tflite
#   Data/        dữ liệu kiểm thử (pcap, conntrack, cửa sổ mẫu + xác suất Python)
#   Incl/        header (.h)
#   src/         mã nguồn (.cpp)
#   build/       kết quả build: build/bin (chương trình), build/lib (thư viện)
#   thirdparty/  thư viện bên thứ 3 (mã nguồn TensorFlow v2.20.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(IOTGUARD_DIR "${CMAKE_CURRENT_LIST_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")

# Mã nguồn TensorFlow (v2.20.0, trùng bản đã dùng để convert .tflite)
set(TENSORFLOW_SOURCE_DIR "${IOTGUARD_DIR}/thirdparty/tensorflow" CACHE PATH
    "Thư mục chứa mã nguồn TensorFlow")
option(IOTGUARD_WITH_PCAP "Build chương trình iot_guard đọc gói bằng libpcap" ON)

# TF 2.20: release_version.h cần các macro mà Bazel tự truyền vào, CMake của TFLite thì không.
# Giá trị lấy từ tensorflow/tf_version.bzl.
add_compile_definitions(TF_MAJOR_VERSION=2 TF_MINOR_VERSION=20 TF_PATCH_VERSION=0 [[TF_VERSION_SUFFIX=""]])

# TensorFlow Lite build bằng CMake chính thức của TF (tensorflow/lite/CMakeLists.txt).
# Khi cross-compile cho router MIPS: thêm -DTFLITE_ENABLE_XNNPACK=OFF.
add_subdirectory("${TENSORFLOW_SOURCE_DIR}/tensorflow/lite"
                 "${CMAKE_BINARY_DIR}/tensorflow-lite" EXCLUDE_FROM_ALL)

add_library(iotguard STATIC
  src/types.cpp
  src/packet_parser.cpp
  src/features.cpp
  src/model.cpp
  src/detector.cpp
  src/conntrack.cpp
)
# Incl/ chứa header tên chung (features.h, types.h, model.h): dùng -iquote thay vì -I để chỉ
# #include "..." tìm vào đây, tránh che header hệ thống (glibc có <features.h>).
target_compile_options(iotguard PUBLIC "SHELL:-iquote ${IOTGUARD_DIR}/Incl")
target_link_libraries(iotguard PUBLIC tensorflow-lite)
target_compile_options(iotguard PRIVATE -Wall -Wextra)

# Kiểm tra mô hình: chạy cửa sổ đã xuất từ Python, so xác suất, đo tốc độ
add_executable(model_check src/model_check.cpp)
target_link_libraries(model_check iotguard)

# Kiểm thử đơn vị (mặc định dùng Model/ và Data/)
add_executable(unit_tests src/unit_tests.cpp)
target_link_libraries(unit_tests iotguard)
target_compile_definitions(unit_tests PRIVATE IOTGUARD_DIR="${IOTGUARD_DIR}")

if(IOTGUARD_WITH_PCAP)
  find_path(PCAP_INCLUDE_DIR pcap.h)
  find_library(PCAP_LIBRARY pcap)
  if(PCAP_INCLUDE_DIR AND PCAP_LIBRARY)
    add_executable(iot_guard src/iot_guard.cpp)
    target_include_directories(iot_guard PRIVATE ${PCAP_INCLUDE_DIR})
    target_link_libraries(iot_guard iotguard ${PCAP_LIBRARY})
  else()
    message(WARNING "Không tìm thấy libpcap: bỏ qua iot_guard")
  endif()
endif()
