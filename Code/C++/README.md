# iot_guard: triển khai mô hình phát hiện DoS chiều đi bằng TensorFlow Lite C++

Chương trình chạy trên router. Mỗi giây, với từng thiết bị trong LAN, nó:

```
gói tin (libpcap) ──► bộ đếm theo (thiết bị, giây) ──► 20 đặc trưng ──► cửa sổ 10 s / 30 s ──► TFLite ──► luật k giây ──► cảnh báo
conntrack (tùy chọn) ─┘ (nhánh UDP)
```

Mô hình là file `.tflite` lấy thẳng từ `quantize_model.ipynb`, chép vào `Model/` (`holdout_int8.tflite`, `holdout_float32.tflite`). Lớp chuẩn hóa μ/σ nằm sẵn trong mô hình, nên C++ chỉ cần tính đặc trưng thô.

## Cấu trúc

```
Code/C++/
├── CMakeLists.txt
├── README.md
├── Model/          mô hình .tflite
├── Data/           dữ liệu kiểm thử
├── Incl/           header (.h)
├── src/            mã nguồn (.cpp)
├── scripts/        script Python so khớp với notebook
├── build/          kết quả build (bin/: chương trình, lib/: thư viện, *.log)
└── thirdparty/     thư viện bên thứ 3 (mã nguồn TensorFlow v2.20.0)
```

| Thư mục / file | Nội dung |
|---|---|
| `Model/holdout_int8.tflite` | Mô hình int8 bên trong, vào/ra float32 (70 KB). Bản chép từ `Data/After_Process/smarthome_v1/models/int8/` |
| `Model/holdout_float32.tflite` | Mô hình float32 (115 KB), nên dùng trên router (xem mục tốc độ) |
| `Model/quant_info.json` | Thông tin lượng tử hóa của notebook quantize |
| `Data/sessions/<phiên>/` | `capture.pcap`, `conntrack_start.txt`, `conntrack_end.txt`, `manifest.json` của 4 phiên holdout test: SYN (`A3_dos_syn_gateway_rep1_2026-12-14`), ICMP (`A2_dos_icmp_gateway_rep1_2026-12-14`), UDP (`A4_ddos_udp_rep1_2026-12-07`), bình thường (`CL6_configchange_rep2_2026-12-03`) |
| `Data/windows/holdout_sample.bin` | 4.000 cửa sổ holdout test (1.000 mỗi lớp), định dạng của `model_check` |
| `Data/windows/holdout_sample_{int8,float32}.bin` | Xác suất Python (TFLite int8 / Keras float32) trên các cửa sổ đó, dùng cho `--expect` |
| `Data/windows/holdout_sample_labels.bin` | Nhãn thật (int32) |
| `Incl/types.h`, `src/types.cpp` | MAC, IPv4, `PacketInfo` (các trường giống tshark trong notebook) |
| `Incl/packet_parser.h`, `src/packet_parser.cpp` | Tách trường từ frame Ethernet (VLAN, IPv4, TCP/UDP/ICMP; gói lỗi ICMP lấy cổng của header bên trong, giống tshark) |
| `Incl/features.h`, `src/features.cpp` | `FeatureExtractor`: bộ đếm theo (thiết bị, giây), chép đúng `clean_packets`, `count_per_second`, `ct_udp_from_pcap` (data_processing) và `make_features`, `make_ct_features` (feature_extraction) |
| `Incl/model.h`, `src/model.cpp` | `TfliteModel`: nạp `.tflite`, tìm đầu vào theo tên `pcap` / `conntrack`, chạy cả lô thiết bị một lần; tự lượng tử hóa nếu đầu vào là int8 |
| `Incl/detector.h`, `src/detector.cpp` | Cửa sổ trượt 30 giây cho từng thiết bị, chạy mô hình, luật cảnh báo k giây liên tiếp (giống `alarm_table` trong evaluate_model) |
| `Incl/conntrack.h`, `src/conntrack.cpp` | Đọc `/proc/net/nf_conntrack` mỗi giây cho nhánh UDP khi chạy trên router (luồng UDP bị PPE offload nên tcpdump không thấy) |
| `src/iot_guard.cpp` | Chương trình chính: `-r file.pcap` (phát lại) hoặc `-i br-lan` (trực tiếp) |
| `src/model_check.cpp` | Chạy mô hình trên cửa sổ xuất từ Python, so xác suất (`--expect`), đo tốc độ |
| `src/unit_tests.cpp` | Kiểm thử đơn vị (mặc định dùng `Model/` và `Data/`) |
| `scripts/make_test_data.py` | Tạo lại `Data/` từ dataset gốc và kết quả Python |
| `scripts/check_model.py` | So TFLite C++ với Python trên toàn bộ holdout test |
| `scripts/check_pcap_replay.py` | Phát lại `capture.pcap` gốc, so bộ đếm, đặc trưng và dự đoán với notebook |

`Incl/` được thêm vào bằng `-iquote` thay vì `-I`: vài header có tên chung (`features.h` trùng `<features.h>` của glibc), nên chỉ `#include "..."` được tìm trong `Incl/`.

## Build trên máy x86 (để thử)

Cần `cmake` ≥ 3.16, `g++` ≥ 9, `libpcap-dev`, và mạng Internet ở lần build đầu (CMake của TFLite tự tải abseil, eigen, flatbuffers, XNNPACK...).

```bash
cd Code/C++
# Lần đầu: lấy mã nguồn TensorFlow (đã có sẵn trong thirdparty/)
git clone --depth 1 --branch v2.20.0 https://github.com/tensorflow/tensorflow.git thirdparty/tensorflow

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 80          # lần đầu khá lâu vì phải build TFLite
```

Kết quả: `build/bin/iot_guard`, `build/bin/model_check`, `build/bin/unit_tests`; thư viện tĩnh (`libiotguard.a`, `libtensorflow-lite.a`...) ở `build/lib/`.

## Chạy

```bash
M=Model/holdout_float32.tflite
S=Data/sessions/A3_dos_syn_gateway_rep1_2026-12-14
W=Data/windows

# Kiểm thử đơn vị (không tham số: dùng Model/holdout_int8.tflite và một file conntrack trong Data/)
./build/bin/unit_tests
./build/bin/unit_tests $M

# So mô hình C++ với xác suất Python đã lưu trong Data/ (không cần Python)
./build/bin/model_check --model $M --in $W/holdout_sample.bin \
    --expect $W/holdout_sample_float32.bin --labels $W/holdout_sample_labels.bin
./build/bin/model_check --model Model/holdout_int8.tflite --in $W/holdout_sample.bin \
    --expect $W/holdout_sample_int8.bin --labels $W/holdout_sample_labels.bin

# Phát lại một phiên. --not-device: MAC không phải thiết bị IoT (router, máy điều khiển, máy nạn nhân)
./build/bin/iot_guard --model $M -r $S/capture.pcap \
    --not-device a4:f4:c2:0b:93:05 --not-device dc:a6:32:c8:be:fe --not-device 50:bb:b5:e9:ae:30 \
    --drop-mac dc:a6:32:c8:be:fe

# Đo tốc độ suy luận
./build/bin/model_check --model $M --bench 20000

# So với Python trên toàn bộ dữ liệu (dùng python_env có tensorflow, pandas, sklearn)
python scripts/check_model.py
python scripts/check_pcap_replay.py
```

Mỗi đợt cảnh báo in một dòng khi bật và một dòng khi tắt:

```
2026-12-14T09:12:41Z CANH_BAO_BAT  thiet_bi=a4:f4:c2:0b:7e:9f  loai=syn  p=1.000  (3 giay lien tiep)
2026-12-14T09:17:40Z CANH_BAO_TAT  thiet_bi=a4:f4:c2:0b:7e:9f
```

Tùy chọn `--dump-counters` và `--dump-pred` ghi CSV theo (thiết bị, giây) để kiểm tra. Xem đầy đủ bằng `./build/bin/iot_guard` không tham số.

## Chạy trên router (chưa thử trên thiết bị thật)

```bash
iot_guard --model /etc/iot_guard/holdout_float32.tflite -i br-lan \
    --not-device <MAC router> --conntrack /proc/net/nf_conntrack
```

- `--conntrack`: nhánh B (4 đặc trưng `ct_*`) lấy từ bảng conntrack thay vì đếm gói UDP. Cần `sysctl -w net.netfilter.nf_conntrack_acct=1`.
- IP của luồng conntrack được đổi sang MAC bằng IP học từ gói và `/proc/net/arp`.

### Cross-compile cho OpenWrt

Dùng OpenWrt SDK đúng bản firmware của router, rồi trỏ CMake vào toolchain của SDK:

```bash
export STAGING_DIR=<sdk>/staging_dir
TC=<sdk>/staging_dir/toolchain-<arch>_gcc-<ver>_musl
cmake -S . -B build-openwrt -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=<aarch64|arm|mipsel> \
    -DCMAKE_C_COMPILER=$TC/bin/<triple>-gcc -DCMAKE_CXX_COMPILER=$TC/bin/<triple>-g++ \
    -DCMAKE_FIND_ROOT_PATH=<sdk>/staging_dir/target-<arch>_musl \
    -DTFLITE_ENABLE_XNNPACK=OFF        # bắt buộc với MIPS; với ARM64 có thể để ON
cmake --build build-openwrt -j 80 --target iot_guard
```

Chương trình ra ở `build-openwrt/bin/iot_guard`; chép lên router cùng `Model/holdout_float32.tflite`.

Trên router cần gói `libpcap` (`opkg install libpcap`) và `libstdcpp`. TFLite được link tĩnh vào `iot_guard`.

## Kết quả kiểm tra trên x86 (2026-12-15)

**Kiểm thử đơn vị** (`unit_tests`): 40/40 đạt, với cả mô hình int8 và float32.

**Cửa sổ mẫu trong `Data/windows`** (`model_check --expect`, 4.000 cửa sổ): int8 trùng từng bit với Python TFLite; float32 lệch tối đa 1,2e-7 so với Keras; cả hai 0 cửa sổ khác argmax, độ chính xác 100%.

**Mô hình C++ so với Python**, trên 117.828 cửa sổ holdout test (`check_model.py`):

| So sánh | \|Δp\| lớn nhất | Cùng argmax | Macro-F1 (3 lớp tấn công) |
|---|---|---|---|
| C++ int8 với Python TFLite int8 | 0 (trùng từng bit) | 100% | 0,999425 = 0,999425 |
| C++ float32 với Keras float32 | 6e-7 | 100% | 0,999712 = 0,999712 |
| C++ int8 với C++ float32 | 0,353 | 99,998% (lệch 2 cửa sổ) | 0,999425 / 0,999712 |

**Phát lại pcap gốc, so với notebook**, trên toàn bộ 55 phiên, 7,1 triệu frame (`check_pcap_replay.py --sessions <cả 55 phiên>`):

| Tầng | Kết quả |
|---|---|
| Bộ đếm theo (thiết bị, giây) | 792.834 / 792.851 dòng khớp hoàn toàn, lệch 17 dòng (0,002%) ở 7 phiên |
| Dự đoán (mô hình int8) | 613.556 / 613.556 cửa sổ cùng argmax, \|Δp\| ≤ 5e-8 |

17 dòng lệch có nguyên nhân là gói có timestamp lùi (≤ 3 ms) qua ranh giới giây trong pcap. Chương trình chạy theo dòng thời gian nên cộng gói đó vào giây đang mở, còn notebook sắp xếp theo thời gian rồi gán đúng giây. Không cửa sổ nào đổi dự đoán vì chuyện này.

Các cửa sổ UDP có `ct_synthetic = 1` không được so, vì flood UDP không có trong pcap (đã bị PPE offload) và notebook phải nội suy nhánh B. Khi phát lại pcap, C++ không thấy flood UDP và không cảnh báo. Đó là đúng với dữ liệu: trên router, phải dùng `--conntrack` để bắt UDP.

**Tốc độ** (`model_check --bench`, 1 luồng, x86, mỗi lần chạy một cửa sổ):

| Mô hình | Có XNNPACK | Không XNNPACK (như trên router MIPS) |
|---|---|---|
| float32 (115 KB) | 26 µs | 68 µs |
| int8 (70 KB) | 78 µs | 358 µs |

Bản int8 chậm hơn float32 trên x86 vì 7 khối LayerNorm cùng các bước chuyển đổi int8/float. Trên router không có XNNPACK, nên chọn float32 nếu RAM cho phép. Khi phát lại các phiên có khoảng 12 thiết bị, tổng thời gian suy luận cao nhất là 1,1 ms mỗi giây.

## Những điểm chưa kiểm chứng

1. **Chưa chạy trên router.** Tốc độ và RAM ở mục "Kết quả" đo trên x86.
2. **Nhánh conntrack trên router** chỉ được kiểm thử bằng file conntrack trong dataset. Cần xác nhận rằng khi PPE hardware offload bật, bộ đếm `packets=` của conntrack vẫn tăng. Nếu không tăng, cần đọc bộ đếm của flow offload thay thế.
3. **PPE cũng làm thiếu gói TCP và ICMP trong pcap** của các luồng đã được offload. Dữ liệu train lấy từ `capture.pcap` trên `br-lan`, nên khi triển khai cần bắt gói ở cùng vị trí, với cùng cấu hình offload.
4. Khi chạy trực tiếp, một thiết bị cần đủ **30 giây** lịch sử liên tiếp mới bắt đầu được dự đoán, giống cách cắt cửa sổ lúc train.
