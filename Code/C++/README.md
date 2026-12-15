# iot_guard

Chương trình C++ phát hiện **thiết bị IoT trong mạng nhà đang flood ra một máy chủ bên ngoài** (DoS chiều đi). Mỗi thiết bị được xét riêng. Đầu vào là dữ liệu lấy từ router: file pcap (tcpdump) và log bảng conntrack. Đầu ra là sự kiện cảnh báo theo từng thiết bị, gồm loại tấn công: `syn`, `icmp` hoặc `udp`.

Mô hình là mạng TCN hai nhánh, train trong các notebook của dự án và chạy bằng TensorFlow Lite C++ (v2.20.0). Phần xử lý chạy trên 5 luồng pthread.

```
pcap ───────────► bộ đếm theo (thiết bị, giây) ──► 20 đặc trưng ──► cửa sổ 10 s / 30 s ──► TFLite ──► luật k giây ──► cảnh báo
log conntrack ──┘ (nhánh UDP; không có thì đếm từ pcap)
```

---

## 1. Yêu cầu

### Build

| Thành phần | Yêu cầu | Đã thử |
|---|---|---|
| Hệ điều hành | Linux (dùng pthread, `sigtimedwait`, `pthread_setname_np`) | Ubuntu 22.04 x86_64 |
| CMake | ≥ 3.16 | 3.22.1 |
| Trình biên dịch | g++ ≥ 9 (C++17) | g++ 11.4 |
| TensorFlow | Mã nguồn **v2.20.0** trong `thirdparty/tensorflow` (cùng bản đã dùng để convert `.tflite`) | |
| Mạng | Cần Internet ở lần build đầu: CMake của TFLite tự tải abseil, eigen, flatbuffers, XNNPACK... | |

Không cần libpcap: chương trình tự đọc định dạng pcap.

### Chạy

- **Mô hình**: `Model/holdout_int8.tflite` (70 KB) hoặc `Model/holdout_float32.tflite` (115 KB). Cả hai có vào/ra là float32, và lớp chuẩn hóa nằm sẵn trong mô hình.
- **File pcap**: định dạng pcap thường (`tcpdump -w`), không dùng pcapng. Link-type phải là Ethernet. Nên bắt trên `br-lan` của router, cùng vị trí với lúc thu dữ liệu train.
- **Log conntrack** (tùy chọn, xem mục 4.3). Router cần bật `sysctl -w net.netfilter.nf_conntrack_acct=1` để có bộ đếm `packets=`.
- **Tài nguyên** (đo trên x86): file chạy 8 MB (TFLite link tĩnh), RAM khoảng 25 MB. Suy luận mất 0,2–0,8 ms cho mỗi giây dữ liệu với khoảng 12 thiết bị.

---

## 2. Cấu trúc thư mục

```
Code/C++/
├── CMakeLists.txt
├── README.md
├── Model/          mô hình .tflite (+ quant_info.json)
├── Data/           dữ liệu thử, tạo bằng scripts/make_test_data.py (không push lên git)
├── Incl/           header (.h)
├── src/            mã nguồn (.cpp); chương trình chính là main.cpp
├── scripts/        make_test_data.py
├── build/          kết quả build: build/bin/iot_guard (không push)
└── thirdparty/     mã nguồn TensorFlow v2.20.0 (không push)
```

---

## 3. Build

```bash
cd Code/C++
# Lần đầu: lấy mã nguồn TensorFlow
git clone --depth 1 --branch v2.20.0 https://github.com/tensorflow/tensorflow.git thirdparty/tensorflow

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc) --target iot_guard     # lần đầu mất vài phút vì phải build TFLite
```

Kết quả: `build/bin/iot_guard`.

---

## 4. Cách chạy

### 4.1. Tạo dữ liệu thử

```bash
python scripts/make_test_data.py
```

Script chép từ `Data/Raw/Data_SmartHome` (thư mục gốc dự án) sang `Data/sessions/<phiên>/` 4 phiên thuộc holdout test (mô hình chưa thấy khi train):

| Phiên | Nội dung |
|---|---|
| `A3_dos_syn_gateway_rep1_2026-12-14` | SYN flood từ gateway `a4:f4:c2:0b:7e:9f` |
| `A2_dos_icmp_gateway_rep1_2026-12-14` | ICMP flood từ gateway |
| `A4_ddos_udp_rep1_2026-12-07` | UDP flood từ 2 camera; chỉ thấy qua conntrack (luồng bị PPE offload, không có trong pcap) |
| `CL6_configchange_rep2_2026-12-03` | Bình thường |

### 4.2. Đọc file đã ghi xong

```bash
./build/bin/iot_guard --model Model/holdout_int8.tflite \
    --pcap Data/sessions/A3_dos_syn_gateway_rep1_2026-12-14/capture.pcap \
    --not-device a4:f4:c2:0b:93:05 --not-device 50:bb:b5:e9:ae:30 --drop-mac dc:a6:32:c8:be:fe
```

```
iot_guard: mô hình int8, pcap Data/sessions/.../capture.pcap, conntrack đếm từ pcap
2026-12-14T09:08:56Z BAT a4:f4:c2:0b:7e:9f syn p=0.996
Xong: 1200 giây, 647292 gói IPv4, 1 cảnh báo, suy luận 0.72 ms/giây, chạy 1.0 s
```

MAC trong ví dụ là MAC của dataset:

| MAC | Vai trò |
|---|---|
| `a4:f4:c2:0b:93:05` | router |
| `50:bb:b5:e9:ae:30` | máy nạn nhân |
| `dc:a6:32:c8:be:fe` | Raspberry Pi điều khiển thí nghiệm; mọi gói của nó bị bỏ |

`--pcap` cũng nhận một thư mục. Khi đó chương trình đọc lần lượt mọi file có `.pcap` trong tên, sắp theo tên; phần số trong tên được so theo giá trị, nên `cap_2` đứng trước `cap_10`.

### 4.3. Theo dõi file router đang gửi về (`--follow`)

Phía laptop, lưu luồng dữ liệu từ router thành file (hai lệnh chạy song song):

```bash
mkdir -p capture/pcap capture/ct
# pcap: -U để tcpdump ghi từng gói ngay, không gom bộ đệm
ssh root@192.168.1.1 'tcpdump -i br-lan -s 256 -U -w -' > capture/pcap/cap_1.pcap
# conntrack: mỗi giây một bản chụp các luồng UDP
ssh root@192.168.1.1 'while true; do echo "#TS $(date +%s)"; grep " udp " /proc/net/nf_conntrack; echo "#END"; sleep 1; done' \
    > capture/ct/ct.log
```

Chạy `iot_guard` trên các file đó trong lúc chúng vẫn đang được ghi:

```bash
./build/bin/iot_guard --model Model/holdout_float32.tflite \
    --pcap capture/pcap --ct-log capture/ct --follow --stats 10 \
    --not-device a4:f4:c2:0b:93:05 --drop-mac <MAC laptop>
```

Định dạng log conntrack: mỗi khối bắt đầu bằng `#TS <giây unix>` và kết thúc bằng `#END`. Nội dung khối là nguyên văn các dòng của `/proc/net/nf_conntrack`. Khối thiếu `#END` bị bỏ. Có thể chèn thêm khối `#ARP <ts>` ... `#END`, chứa nguyên văn `/proc/net/arp`, để đổi IP sang MAC cho thiết bị chưa thấy trong pcap. Xem `Incl/ct_log.h`.

> Hai lệnh phía router ở trên chưa được thử trên router thật.

Dừng: nhấn Ctrl+C một lần để ngừng đọc và xử lý nốt dữ liệu đã đọc; nhấn lần hai để thoát ngay.

### 4.4. Tùy chọn

| Tùy chọn | Mặc định | Ý nghĩa |
|---|---|---|
| `--model FILE` | (bắt buộc) | Mô hình `.tflite` |
| `--pcap FILE\|DIR` | (bắt buộc) | File pcap, hoặc thư mục chứa nhiều file pcap |
| `--ct-log FILE\|DIR` | không | Log conntrack. Không có thì 4 bộ đếm `ct_*` được đếm từ gói UDP trong pcap |
| `--follow` | tắt | File vẫn đang được ghi: chờ dữ liệu mới, tự sang file mới |
| `--idle-exit S` | 0 (không) | Follow: dừng khi pcap không có dữ liệu mới trong S giây |
| `--latest` | tắt | Thư mục: bỏ các file cũ, bắt đầu từ file mới nhất |
| `--ct-timeout S` | 3 | Follow: thời gian tối đa chờ conntrack của một giây; quá thì dùng số đếm từ pcap |
| `--stats S` | 0 (tắt) | Follow: in thống kê mỗi S giây |
| `--k N` | 3 | Số giây liên tiếp bị dự đoán là tấn công thì bật cảnh báo |
| `--lan CIDR` | `192.168.1.0/24` | Mạng LAN |
| `--router-ip IP` | `192.168.1.1` | IP router (để bỏ phiên SSH quản trị) |
| `--not-device MAC` | | MAC không phải thiết bị IoT: router, máy điều khiển, máy nạn nhân. Lặp lại được |
| `--drop-mac MAC` | | Bỏ mọi gói tới/từ MAC này. Lặp lại được |
| `--keep-router-ssh` | tắt | Không bỏ phiên SSH vào router |
| `--flow-state-ttl S` | 600 | Quên trạng thái một luồng sau S giây im lặng (giới hạn bộ nhớ) |
| `--device-idle S` | 3600 | Ngừng theo dõi thiết bị im lặng quá S giây |
| `--threads N` | 1 | Số luồng TFLite |
| `--no-xnnpack` | tắt | Không dùng delegate XNNPACK |

### 4.5. Đầu ra và mã thoát

**stdout** chỉ chứa sự kiện cảnh báo, mỗi dòng một sự kiện:

```
2026-12-14T03:48:29Z BAT c4:2c:7b:14:3e:15 udp p=0.996     <- bật: thời điểm (UTC, giờ router), MAC, loại, xác suất
2026-12-14T03:52:10Z TAT c4:2c:7b:14:3e:15                 <- tắt
```

**stderr** chứa:

- một dòng khởi động;
- dòng `[stats] <giây mới nhất>, trễ <s>, <số thiết bị>` nếu có `--stats`;
- một dòng `Xong:` tổng kết;
- dòng `Chú ý:`, chỉ khi dữ liệu vào có vấn đề: giây thiếu conntrack, khối conntrack hỏng hoặc đến trễ, bản ghi pcap bị cắt dở.

| Mã thoát | Ý nghĩa |
|---|---|
| 0 | Chạy xong, kể cả khi dừng bằng Ctrl+C lần 1 |
| 1 | Lỗi: không nạp được mô hình, không thấy đầu vào, file pcap hỏng, TFLite lỗi |
| 2 | Sai tham số (in hướng dẫn) |
| 130 | Ctrl+C lần 2 |

---

## 5. Cách hoạt động

### 5.1. Thiết bị và traffic được đếm

- **Thiết bị** được xác định bằng MAC. Chiều đi là gói có MAC nguồn là thiết bị; chiều về là gói unicast có MAC đích là thiết bị.
- Chỉ đếm traffic **ra ngoài LAN**. Gói tới LAN, multicast hoặc broadcast không được tính.
- Trước khi đếm, chương trình bỏ:
  - gói tới/từ `--drop-mac`;
  - phiên SSH vào router;
  - các MAC `--not-device`, không bao giờ được coi là thiết bị.

  Đây là bước `clean_packets` của notebook.
- Chỉ xử lý gói IPv4, kể cả có VLAN. Gói ICMP báo lỗi lấy cổng từ header bên trong, giống tshark.

### 5.2. Đặc trưng (mỗi thiết bị, mỗi giây)

- **Nhánh A (pcap), 16 đặc trưng:** `pkts_out`, `bytes_out`, `pkts_in`, `avg_size_out`, `syn_out`, `syn_share`, `rst_share`, `synack_per_syn`, `icmp_echo_out`, `echo_share`, `reply_per_echo`, `udp_out`, `udp_reply_ratio`, `top1_share`, `n_dst_ip`, `newflow_share`.
- **Nhánh B (conntrack, UDP chưa có trả lời), 4 đặc trưng:** `ct_unrep_pps`, `ct_unrep_flows`, `ct_top1_share`, `ct_new_flows`.

Luồng là bộ (IP đích, giao thức, cổng nguồn, cổng đích). Luồng được tính là mới nếu im lặng quá 30 giây. Công thức chép đúng `data_processing.ipynb` và `feature_extraction.ipynb`.

### 5.3. Mô hình và luật cảnh báo

- **Cửa sổ:** nhánh A lấy 10 giây cuối (10×16), nhánh B lấy 30 giây cuối (30×4).
- **Khởi động:** một thiết bị cần đủ **30 giây liên tiếp** mới bắt đầu được dự đoán. Nếu mất một giây, việc đếm bắt đầu lại.
- **Lớp:** `normal`, `syn`, `icmp`, `udp` (argmax của softmax).
- **Bật cảnh báo:** khi `k` giây liên tiếp (mặc định 3) đều bị dự đoán là tấn công.
- **Tắt cảnh báo:** ở giây đầu tiên được dự đoán là `normal`.
- **Lô:** mọi thiết bị trong cùng một giây được chạy chung một lần qua TFLite.

### 5.4. Đường ống 5 luồng pthread

```
T1 pcap_reader  ─┐ lô gói (1024)
                 ├──► q_in ──► T3 aggregator ──► q_rows ──► T4 inference ──► q_out ──► T5 output
T2 ct_reader    ─┘ bản chụp       bộ đếm theo giây,        Detector + TFLite        in cảnh báo
                                  ghép conntrack           (chỉ luồng này dùng      (stdout)
                                  vào đúng giây            interpreter)
luồng chính: chờ Ctrl+C bằng sigtimedwait, in thống kê
```

- **Hàng đợi:** giữa các luồng là hàng đợi có giới hạn (256 phần tử; mutex và 2 condition variable). Khi luồng sau chậm, luồng đọc file phải chờ, nên bộ nhớ không tăng mãi.
- **Tín hiệu:** SIGINT và SIGTERM bị chặn ở mọi luồng; chỉ luồng chính nhận, bằng `sigtimedwait`. Vì vậy không có hàm xử lý tín hiệu chạy chen vào giữa các luồng khác.
- **Thời gian:** lấy từ timestamp của router trong dữ liệu (gói pcap, dòng `#TS`), không lấy từ đồng hồ laptop. Nhờ vậy phát lại nhanh và chạy thật đi cùng một đường code, và đồng hồ laptop lệch so với router cũng không ảnh hưởng.
- **Ghép conntrack:** phần tăng giữa bản chụp `ts_{k-1}` và `ts_k` được gán cho các giây `floor(ts_{k-1}) .. floor(ts_k)-1`. Nếu mất bản chụp ở giữa thì chia đều, tối đa cho 60 giây.
- **Thiếu conntrack:** một giây không có số liệu conntrack (mất bản chụp, trễ quá `--ct-timeout`, log đã hết) thì 4 bộ đếm `ct_*` lấy từ gói UDP trong pcap.
- **Không `--follow`:** một giây chỉ được đóng khi đã có conntrack bao phủ, hoặc khi log conntrack đã hết. Vì vậy kết quả không phụ thuộc tốc độ giữa các luồng.
- **Có `--follow`:**
  - Khi có file mới hơn trong thư mục, chương trình chờ 300 ms rồi mới chuyển sang file đó. Bản ghi dở ở cuối file cũ bị bỏ.
  - Pcap không có gói trong 2 giây: thời gian vẫn trôi theo giờ router trong log conntrack, hoặc ngoại suy từ gói cuối nếu không có conntrack. Nhờ vậy cảnh báo vẫn tắt được khi luồng tấn công dừng hẳn.
  - Chương trình tự kiểm tra dữ liệu mới mỗi 50 ms.

---

## 6. Mô tả mã nguồn

Header nằm trong `Incl/`, phần cài đặt trong `src/`, mọi thứ trong namespace `iotguard`. `Incl/` được thêm bằng `-iquote` thay vì `-I`, vì `features.h` trùng tên với `<features.h>` của glibc.

| File | Chức năng | Thành phần chính |
|---|---|---|
| `src/main.cpp` | Chương trình chính: đọc tham số, nạp và kiểm tra mô hình, chặn tín hiệu, chạy `Pipeline`, in cảnh báo và tổng kết | `parse_args`, `Reporter` (chạy trên T5), `main` |
| `pipeline.h/.cpp` | Đường ống 5 luồng (mục 5.4): tạo và dừng luồng, ghép conntrack theo giây, xử lý thiếu conntrack, đóng giây khi pcap im lặng | `PipelineConfig`, `Pipeline` (`start`, `request_stop`, `finished`, `join`, `stats`, `error`), `SecondResult`, `PipelineStats` |
| `file_follower.h/.cpp` | Đọc file hoặc thư mục kiểu `tail -f`: chờ dữ liệu mới, tự sang file mới, bỏ bản ghi dở. Tự đọc pcap (µs/ns, cả hai thứ tự byte), từ chối pcapng, coi bản ghi > 256 KB là hỏng | `FileFollower` (`read`, `read_line`), `PcapStreamReader`, `natural_less` |
| `ct_log.h/.cpp` | Tách log conntrack thành từng bản chụp (`#TS`) và bảng ARP (`#ARP`), đếm khối hỏng | `CtLogParser` (`feed`, `drop_partial`), `CtSnapshot` |
| `conntrack.h/.cpp` | Từ một bản chụp bảng conntrack, tính phần tăng `packets=` của từng luồng UDP ra ngoài LAN, thành 4 bộ đếm `ct_*` theo IP nguồn | `ConntrackPoller::poll_stream`, `CtCounters` |
| `packet_parser.h/.cpp` | Tách trường từ frame Ethernet: VLAN, IPv4, TCP/UDP/ICMP, ICMP lỗi | `parse_ethernet_frame` |
| `features.h/.cpp` | Bộ đếm theo (thiết bị, giây), theo dõi luồng, tính 20 đặc trưng; giây được đóng theo dòng thời gian của gói | `FeatureExtractor` (`on_packet`, `advance_to`, `flush`, `touch_device`), `SecondCounters`, `compute_features` |
| `model.h/.cpp` | Nạp `.tflite`, tìm 2 đầu vào theo tên (`pcap`, `conntrack`), đổi kích thước lô, tự lượng tử hóa nếu tensor là int8, tắt log INFO của TFLite | `TfliteModel` (`load`, `predict`), `ModelOptions` |
| `detector.h/.cpp` | Lịch sử 30 giây của từng thiết bị, ghép cửa sổ, chạy mô hình theo lô, luật k giây | `Detector::process_second`, `Prediction`, `kClassNames` |
| `pthread_util.h/.cpp` | Lớp bọc pthread kiểu RAII: `Mutex`, `LockGuard`, `CondVar` (chờ có hạn theo `CLOCK_MONOTONIC`), `Thread` (đặt tên luồng) | `mono_now`, `sleep_ms` |
| `blocking_queue.h` | Hàng đợi có giới hạn giữa các luồng: `push` chờ khi đầy, `pop` có hạn chờ, `close` để kết thúc | `BlockingQueue<T>` |
| `types.h/.cpp` | Kiểu dùng chung và hàm đọc/in MAC, IPv4, CIDR | `Mac`, `PacketInfo`, `parse_mac`, `parse_cidr` |
| `scripts/make_test_data.py` | Tạo `Data/sessions/` từ dataset gốc | |

Một số hằng số nằm trong code thay vì tùy chọn dòng lệnh:

| Hằng số | Giá trị | Nằm ở |
|---|---|---|
| Lô gói T1 → T3 | 1024 | `PipelineConfig::batch` |
| Sức chứa mỗi hàng đợi | 256 | `PipelineConfig::queue_capacity` |
| Chu kỳ kiểm tra file | 50 ms | `PipelineConfig::poll_ms` |
| Thời gian không có gói thì tự đóng giây | 2 s | `PipelineConfig::idle_advance` |
| Thời gian chờ trước khi chuyển file | 300 ms | `FollowOptions::switch_grace_ms` |
| Thời gian im lặng để tính là luồng mới | 30 s | `ExtractorConfig::flow_timeout` |
| Số giây tối đa để chia phần tăng conntrack | 60 | `pipeline.cpp` |

---

## 7. Kết quả kiểm tra (x86, 2026-12-15)

| Kiểm tra | Kết quả |
|---|---|
| C++ int8 so với Python TFLite int8, 117.828 cửa sổ holdout | Trùng từng bit, Macro-F1 0,999425 |
| C++ float32 so với Keras, 117.828 cửa sổ | \|Δp\| ≤ 6e-7, cùng argmax 100% |
| Phát lại pcap gốc của 55 phiên, so với notebook | 792.834/792.851 dòng bộ đếm khớp (17 dòng lệch do gói có timestamp lùi ≤ 3 ms); 613.556/613.556 cửa sổ cùng argmax |
| `--follow` khi pcap và conntrack đang được ghi (nhanh gấp 60 lần, có xoay file, ghi nửa bản ghi) | Trùng với chế độ đọc file đã ghi xong; 0 bản chụp đến trễ |
| `--ct-log` với log nội suy của phiên UDP | 1.200/1.200 giây dùng conntrack; cả hai camera tấn công bị cảnh báo `udp` |
| Kiểm thử đơn vị (hàng đợi 2 luồng, file đang ghi + xoay file, log conntrack hỏng) | 76/76 đạt |
| Sau khi dọn code | Cảnh báo trên 4 phiên trong `Data/` và phiên UDP có `--ct-log` trùng với bản trước |

Các công cụ dùng cho những phép kiểm tra này (`model_check`, `unit_tests`, `check_model.py`, `check_pcap_replay.py`) đã được bỏ khỏi thư mục khi dọn code.

Tốc độ một cửa sổ, 1 luồng:

| Mô hình | Có XNNPACK | Không XNNPACK |
|---|---|---|
| float32 | 26 µs | 68 µs |
| int8 | 78 µs | 358 µs |

Bản int8 chậm hơn vì có các bước chuyển đổi int8/float quanh LayerNorm. Trên router MIPS không có XNNPACK, nên dùng float32 nếu RAM cho phép.

---

## 8. Cross-compile cho OpenWrt

```bash
export STAGING_DIR=<sdk>/staging_dir
TC=<sdk>/staging_dir/toolchain-<arch>_gcc-<ver>_musl
cmake -S . -B build-openwrt -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=<aarch64|arm|mipsel> \
    -DCMAKE_C_COMPILER=$TC/bin/<triple>-gcc -DCMAKE_CXX_COMPILER=$TC/bin/<triple>-g++ \
    -DCMAKE_FIND_ROOT_PATH=<sdk>/staging_dir/target-<arch>_musl \
    -DTFLITE_ENABLE_XNNPACK=OFF        # bắt buộc với MIPS; với ARM64 có thể để ON
cmake --build build-openwrt -j$(nproc) --target iot_guard
```

Trên router chỉ cần thêm gói `libstdcpp`. Chưa build thử bằng SDK thật.

---

## 9. Hạn chế và điểm chưa kiểm chứng

1. **Chưa chạy trên router hoặc với dữ liệu trực tiếp từ router.** Tốc độ và RAM ở trên đo trên x86.
2. **Log conntrack theo giây chưa có dữ liệu thật.** Dataset chỉ có bản chụp đầu và cuối phiên, nên `--ct-log` mới được thử với log nội suy tuyến tính. Điều đó chứng minh đường ống chạy đúng, chưa chứng minh phát hiện được UDP trên router thật. Cũng cần xác nhận bộ đếm `packets=` vẫn tăng khi bật PPE hardware offload.
3. **PPE làm thiếu gói trong pcap** của các luồng đã offload. Dữ liệu train lấy từ `capture.pcap` trên `br-lan`, nên cần bắt gói ở cùng vị trí, với cùng cấu hình offload.
4. **Chỉ có IPv4**; gói IPv6 bị bỏ, giống notebook.
5. **Gói có timestamp lùi** qua ranh giới giây được cộng vào giây đang mở (lệch 0,002% dòng so với notebook, không đổi dự đoán).
