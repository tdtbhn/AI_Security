# make tflite   build TensorFlow Lite cho router (một lần, vài phút; cần Internet)
# make          build/iot_guard_debug (còn tên hàm, dùng để gỡ lỗi trên PC)
# make strip    build/iot_guard (bản chép lên router; chỉ cần một file này, model đã nằm bên trong)
SDK_DIR       ?= /home/thang/Work_Space/13.AI-Security/staging_dir_64bit/staging_dir
export TOOLCHAIN_DIR ?= $(SDK_DIR)/toolchain-aarch64_cortex-a53+neon-vfpv4_gcc-13.3.0_musl
# The compiler reads STAGING_DIR to find the target's usr/include and usr/lib
export STAGING_DIR ?= $(SDK_DIR)/target-aarch64_cortex-a53+neon-vfpv4_musl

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

# make STATIC=1 builds a fully static binary
ifeq ($(STATIC),1)
TARGET  := build/iot_guard_static
LDFLAGS := -static
else
TARGET  := build/iot_guard_debug
LDFLAGS := -static-libstdc++ -static-libgcc
endif
LDFLAGS += -Wl,--gc-sections
# TFLite tách thành nhiều thư viện nhỏ phụ thuộc vòng nhau, nên phải nằm trong một nhóm.
# This toolchain omits libgcc_eh (C++ exceptions) from static links; it must follow libstdc++
LDLIBS = -Wl,--start-group $(shell find $(TFLITE_DIR)/lib -name '*.a') -Wl,--end-group -l:libstdc++.a -lgcc_eh

SRCS := $(wildcard src/*.cc src/*.cpp)
OBJS := $(SRCS:src/%=build/%.o)

.PHONY: all tflite strip clean info

all: $(TARGET)

$(TARGET): $(OBJS) $(TFLITE_LIB)
	"$(CXX)" $(CXXFLAGS) $(LDFLAGS) $(OBJS) -o $@ $(LDLIBS)

build/%.o: src/%
	@mkdir -p build
	"$(CXX)" $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

# Chỉ model.cc dùng header của TFLite (thư viện được dịch với C++20)
build/model.cc.o: CPPFLAGS += -isystem $(TF_DIR) -isystem $(TFLITE_DIR)/lib/flatbuffers/include
build/model.cc.o: CXXFLAGS += -std=c++20
build/model.cc.o: | $(TFLITE_LIB)

# Model mặc định được chép vào trong chương trình (.incbin)
build/model.cc.o: model/holdout_float32.tflite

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

strip: build/iot_guard

build/iot_guard: build/iot_guard_debug
	"$(STRIP)" -o $@ $<

clean:
	rm -f build/*.o build/*.d build/iot_guard build/iot_guard_debug build/iot_guard_static

info:
	@"$(CXX)" --version | head -n 1
	@file $(TARGET)

-include $(OBJS:.o=.d)
