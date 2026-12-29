# make onnx     build ONNX Runtime cho router (một lần, 15-30 phút; cần Internet)
# make          build/iot_guard_debug (còn tên hàm, dùng để gỡ lỗi trên PC)
# make strip    build/iot_guard (bản chép lên router; chỉ cần một file này, model đã nằm bên trong)
# Thêm ENGINE=tflite để chạy model .tflite bằng TensorFlow Lite: build/iot_guard_tflite
ENGINE ?= onnx
ifeq ($(filter $(ENGINE),onnx tflite),)
$(error ENGINE phải là onnx hoặc tflite)
endif

SDK_DIR       ?= /home/thang/Work_Space/13.AI-Security/staging_dir_64bit/staging_dir
export TOOLCHAIN_DIR ?= $(SDK_DIR)/toolchain-aarch64_cortex-a53+neon-vfpv4_gcc-13.3.0_musl
# The compiler reads STAGING_DIR to find the target's usr/include and usr/lib
export STAGING_DIR ?= $(SDK_DIR)/target-aarch64_cortex-a53+neon-vfpv4_musl

# ONNX Runtime v1.23.2: cùng bản với Code/C++. Bỏ các phép của mô hình ML cổ điển (cây, SVM...), không dùng tới.
ORT_DIR   := $(CURDIR)/thirdparty/onnxruntime
ONNX_DIR  := $(CURDIR)/build-onnx
ONNX_LIB  := $(ONNX_DIR)/.done
ONNX_OPTS := -Donnxruntime_CROSS_COMPILING=ON -Donnxruntime_BUILD_UNIT_TESTS=OFF -Donnxruntime_DISABLE_ML_OPS=ON

# TensorFlow v2.20.0: cùng bản đã dùng để convert .tflite
TF_DIR     := $(CURDIR)/thirdparty/tensorflow
TFLITE_DIR := $(CURDIR)/build-tflite
TFLITE_LIB := $(TFLITE_DIR)/lib/libtensorflow-lite.a
# CPU của router không có các tập lệnh này; GCC 13 cũng không dịch được một phần trong số đó
# USE_GNU_SOURCE: XNNPACK dịch với -std=c99, musl khi đó giấu CLOCK_MONOTONIC
TFLITE_OPTS := -DTFLITE_ENABLE_XNNPACK=ON -DUSE_GNU_SOURCE=ON -DXNNPACK_ENABLE_KLEIDIAI=OFF \
	$(foreach x,SME SME2 I8MM BF16 DOTPROD FP16_VECTOR FP16_SCALAR,-DXNNPACK_ENABLE_ARM_$(x)=OFF)

CXX      := $(TOOLCHAIN_DIR)/bin/aarch64-openwrt-linux-musl-g++
STRIP    := $(TOOLCHAIN_DIR)/bin/aarch64-openwrt-linux-musl-strip
# -iquote thay vì -I: inc/features.h không được che <features.h> của musl
CPPFLAGS := -iquote inc -MMD -MP
CXXFLAGS := -O2 -Wall -Wextra -std=c++17 -mcpu=cortex-a53

# Thư viện của bộ chạy: ENGINE_LIB là file mốc để biết đã build chưa, ENGINE_DIR chứa mọi file .a
ifeq ($(ENGINE),onnx)
NAME       := build/iot_guard
ENGINE_LIB := $(ONNX_LIB)
ENGINE_DIR := $(ONNX_DIR)
else
NAME       := build/iot_guard_tflite
ENGINE_LIB := $(TFLITE_LIB)
ENGINE_DIR := $(TFLITE_DIR)/lib
endif

# make STATIC=1 builds a fully static binary
ifeq ($(STATIC),1)
TARGET  := $(NAME)_static
LDFLAGS := -static
else
TARGET  := $(NAME)_debug
LDFLAGS := -static-libstdc++ -static-libgcc
endif
LDFLAGS += -Wl,--gc-sections
# Cả hai thư viện đều tách thành nhiều thư viện nhỏ phụ thuộc vòng nhau, nên phải nằm trong một nhóm.
# This toolchain omits libgcc_eh (C++ exceptions) from static links; it must follow libstdc++
LDLIBS = -Wl,--start-group $(shell find $(ENGINE_DIR) -name '*.a') -Wl,--end-group -l:libstdc++.a -lgcc_eh

# Mỗi chương trình chỉ có một bộ chạy: model_onnx.cc hoặc model_tflite.cc
SRCS := $(filter-out src/model_%,$(wildcard src/*.cc)) src/model_$(ENGINE).cc
OBJS := $(SRCS:src/%=build/%.o)

.PHONY: all onnx tflite strip clean info

all: $(TARGET)

$(TARGET): $(OBJS) $(ENGINE_LIB)
	"$(CXX)" $(CXXFLAGS) $(LDFLAGS) $(OBJS) -o $@ $(LDLIBS)

build/%.o: src/%
	@mkdir -p build
	"$(CXX)" $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

# Chỉ model_*.cc dùng header của bộ chạy (TFLite được dịch với C++20)
build/model_onnx.cc.o: CPPFLAGS += -isystem $(ORT_DIR)/include/onnxruntime/core/session
build/model_onnx.cc.o: | $(ONNX_LIB)
build/model_tflite.cc.o: CPPFLAGS += -isystem $(TF_DIR) -isystem $(TFLITE_DIR)/lib/flatbuffers/include
build/model_tflite.cc.o: CXXFLAGS += -std=c++20
build/model_tflite.cc.o: | $(TFLITE_LIB)

# Model mặc định được chép vào trong chương trình (.incbin)
build/model_onnx.cc.o: model/holdout_float32.onnx
build/model_tflite.cc.o: model/holdout_float32.tflite

onnx: $(ONNX_LIB)

# re2: ONNX Runtime cần tới khi link nhưng không nằm trong mục tiêu mặc định.
# Mỗi tiến trình biên dịch cần tới khoảng 1,5 GB RAM; máy ít RAM thì đặt JOBS nhỏ lại
JOBS ?= $(shell nproc)
$(ONNX_LIB): cmake/openwrt-aarch64.cmake
	test -d $(ORT_DIR) || git clone --depth 1 --branch v1.23.2 https://github.com/microsoft/onnxruntime.git $(ORT_DIR)
	cmake -S $(ORT_DIR)/cmake -B $(ONNX_DIR) -DCMAKE_BUILD_TYPE=Release \
	    -DCMAKE_TOOLCHAIN_FILE=$(CURDIR)/cmake/openwrt-aarch64.cmake $(ONNX_OPTS)
	cmake --build $(ONNX_DIR) -j$(JOBS) --target all re2
	touch $@

tflite: $(TFLITE_LIB)

$(TFLITE_LIB): export CMAKE_POLICY_VERSION_MINIMUM = 3.5
$(TFLITE_LIB): cmake/openwrt-aarch64.cmake
	test -d $(TF_DIR) || git clone --depth 1 --branch v2.20.0 https://github.com/tensorflow/tensorflow.git $(TF_DIR)
	cmake -S $(TF_DIR)/tensorflow/lite/tools/cmake/native_tools/flatbuffers -B $(TFLITE_DIR)/flatc -DCMAKE_BUILD_TYPE=Release
	cmake --build $(TFLITE_DIR)/flatc -j$(shell nproc)
	cmake -S $(TF_DIR)/tensorflow/lite -B $(TFLITE_DIR)/lib -DCMAKE_BUILD_TYPE=Release \
	    -DCMAKE_TOOLCHAIN_FILE=$(CURDIR)/cmake/openwrt-aarch64.cmake \
	    -DTFLITE_HOST_TOOLS_DIR=$(TFLITE_DIR)/flatc/flatbuffers-flatc $(TFLITE_OPTS)
	cmake --build $(TFLITE_DIR)/lib -j$(shell nproc) --target tensorflow-lite
	touch $@

strip: $(NAME)

$(NAME): $(NAME)_debug
	"$(STRIP)" -o $@ $<

clean:
	rm -f build/*.o build/*.d build/iot_guard*

info:
	@"$(CXX)" --version | head -n 1
	@file $(TARGET)

-include $(OBJS:.o=.d)
