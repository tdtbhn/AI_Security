# iot_guard

Chương trình C++ phát hiện **thiết bị IoT trong mạng nhà đang flood ra một máy chủ bên ngoài** (DoS chiều đi), **đang quét mạng LAN hoặc đang dò mật khẩu máy khác trong LAN**. Mỗi thiết bị được xét riêng. Đầu vào là dữ liệu lấy từ router: file pcap (tcpdump) và log bảng conntrack. Đầu ra là sự kiện cảnh báo theo từng thiết bị, kèm loại tấn công. Các loại phân biệt được tùy theo mô hình:

| Mô hình | Đầu vào (pcap + conntrack) | Loại tấn công in ra |
|---|---|---|
| **v5** (9 lớp) | 25 + 7 đặc trưng | `syn`, `icmp`, `udp`, `ping_sweep`, `scan_syn`, `scan_connect`, `scan_udp`, `brute` |
| v3, v4 (5 lớp) | 20 + 7 | `syn`, `icmp`, `udp`, `scan` |
| v1, v2 (4 lớp) | 16 + 4, 16 + 7 | `syn`, `icmp`, `udp` |

Chương trình tự nhận ra bản nào từ kích thước đầu vào và đầu ra của file mô hình. **Mô hình trong `Model/` hiện vẫn là v4** (riêng file int8 còn là v3). Mô hình v5 chưa được train; cách chép vào sau khi train ở mục 4.6.

Mô hình là mạng TCN hai nhánh, train trong các notebook của dự án và chạy bằng ONNX Runtime (v1.23.2) hoặc TensorFlow Lite (v2.20.0): chương trình chọn theo đuôi file mô hình. Phần xử lý chạy trên 5 luồng pthread.

```
pcap ───────────► bộ đếm theo (thiết bị, giây) ──► 32 đặc trưng ──► cửa sổ 10 s / 30 s ──► mô hình ──► luật k giây + ngưỡng gói/giây ──► cảnh báo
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
| ONNX Runtime | Bản dựng sẵn **v1.23.2** trong `thirdparty/onnxruntime`. Không cần nếu build với `-DIOTGUARD_ONNX=OFF` | Linux x64 |
| Mạng | Cần Internet ở lần build đầu: CMake của TFLite tự tải abseil, eigen, flatbuffers, XNNPACK... | |

Không cần libpcap: chương trình tự đọc định dạng pcap.

### Chạy

- **Mô hình** (thư mục `Model/`): hiện là v4 và v3, 20 đặc trưng pcap, 7 đặc trưng conntrack, 5 lớp. Cả ba file có vào/ra là float32, và lớp chuẩn hóa nằm sẵn trong mô hình. File int8 do `quantize_model.ipynb` tạo từ 29/12/2026 thì khác: μ, σ ghi kèm trong metadata của file `.tflite`, chương trình tự đọc và chuẩn hóa bằng float trước khi đưa vào mô hình.

  | File | Bản | Chạy bằng |
  |---|---|---|
  | `holdout_float32.onnx` (131 KB) | **v4**, train ngày 2026-12-28 (TCN, seed 42) | ONNX Runtime |
  | `holdout_float32.tflite` (119 KB) | **v4**, cùng trọng số với file `.onnx` | TensorFlow Lite |
  | `holdout_int8.tflite` (69 KB) | **v3** (seed 44), giữ để so sánh | TensorFlow Lite |

  Hai file v4 cho cảnh báo giống nhau (mục 7.0). Bản `.tflite` nhanh hơn và tốn ít RAM hơn.
- **File pcap**: định dạng pcap thường (`tcpdump -w`), không dùng pcapng. Link-type phải là Ethernet. Nên bắt trên `br-lan` của router, cùng vị trí với lúc thu dữ liệu train. **Đừng lọc bỏ gói ARP** (ví dụ `tcpdump ip`): chương trình cần gói hỏi ARP để thấy quét ping.
- **Log conntrack** (tùy chọn, xem mục 4.3). Router cần bật `sysctl -w net.netfilter.nf_conntrack_acct=1` để có bộ đếm `packets=`.
- **Tài nguyên** (đo trên x86, 1 luồng, RAM đo ở phiên `A3_dos_syn_gateway_rep1`): file chạy 8 MB (TFLite link tĩnh), thêm 22 MB thư viện `libonnxruntime.so`.

  | | `.onnx` | `.tflite` |
  |---|---|---|
  | Suy luận mỗi giây dữ liệu, trung vị 18 phiên (nhỏ nhất–lớn nhất) | 0,43 ms (0,35–0,60) | 0,21 ms (0,17–0,31) |
  | RAM | 44 MB | 29 MB |

---

## 2. Cấu trúc thư mục

```
Code/C++/
├── CMakeLists.txt
├── README.md
├── Model/          mô hình .onnx và .tflite (+ quant_info.json)
├── Data/           dữ liệu thử, tạo bằng scripts/make_test_data.py (không push lên git)
├── Incl/           header (.h)
├── src/            mã nguồn (.cpp); chương trình chính là main.cpp
├── scripts/        make_test_data.py
├── build/          kết quả build: build/bin/iot_guard (không push)
└── thirdparty/     mã nguồn TensorFlow v2.20.0, ONNX Runtime v1.23.2 dựng sẵn (không push)
```

---

## 3. Build

```bash
cd Code/C++
# Lần đầu: lấy mã nguồn TensorFlow
git clone --depth 1 --branch v2.20.0 https://github.com/tensorflow/tensorflow.git thirdparty/tensorflow
# Lần đầu: tải ONNX Runtime dựng sẵn cho Linux x64
wget https://github.com/microsoft/onnxruntime/releases/download/v1.23.2/onnxruntime-linux-x64-1.23.2.tgz
echo "1fa4dcaef22f6f7d5cd81b28c2800414350c10116f5fdd46a2160082551c5f9b  onnxruntime-linux-x64-1.23.2.tgz" | sha256sum -c
mkdir -p thirdparty/onnxruntime
tar -xzf onnxruntime-linux-x64-1.23.2.tgz -C thirdparty/onnxruntime --strip-components=1
rm onnxruntime-linux-x64-1.23.2.tgz

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc) --target iot_guard     # lần đầu mất vài phút vì phải build TFLite
```

Kết quả: `build/bin/iot_guard`. Chương trình tìm `libonnxruntime.so` trong `thirdparty/onnxruntime/lib`, nên đừng xoá thư mục đó sau khi build.

Không cần ONNX thì thêm `-DIOTGUARD_ONNX=OFF` vào lệnh `cmake` đầu tiên: chương trình chỉ chạy file `.tflite` và không cần tải ONNX Runtime.

---

## 4. Cách chạy

### 4.1. Tạo dữ liệu thử

```bash
python scripts/make_test_data.py
```

Script chép từ `Data/Raw/Data_SmartHome` (thư mục gốc dự án) sang `Data/sessions/<phiên>/` 5 phiên không dùng để train mô hình v3 và v4 (với v5, phiên R2 nằm trong tập train, chỉ dùng để chạy thử):

| Phiên | Nội dung |
|---|---|
| `A3_dos_syn_gateway_rep1_2026-12-14` | SYN flood từ gateway `a4:f4:c2:0b:7e:9f` |
| `A2_dos_icmp_gateway_rep1_2026-12-14` | ICMP flood từ gateway |
| `A4_ddos_udp_rep1_2026-12-07` | UDP flood từ 2 camera; chỉ thấy qua conntrack (luồng bị PPE offload, không có trong pcap), mà phiên này không có conntrack mỗi giây nên chương trình **không** báo `udp`. Có một lần báo nhầm `scan` ở camera (mục 9) |
| `R2_recon_syn_gateway_01_to_camera_06_top100_low_rep1_2026-12-14` | Gateway quét cổng một camera trong LAN |
| `CL6_configchange_rep2_2026-12-03` | Bình thường |

### 4.2. Đọc file đã ghi xong

```bash
./build/bin/iot_guard --model Model/holdout_float32.onnx \
    --pcap Data/sessions/A3_dos_syn_gateway_rep1_2026-12-14/capture.pcap \
    --not-device a4:f4:c2:0b:93:05 --not-device 50:bb:b5:e9:ae:30 --drop-mac dc:a6:32:c8:be:fe
```

```
iot_guard: mô hình float32 (ONNX Runtime), pcap Data/sessions/.../capture.pcap, conntrack đếm từ pcap
2026-12-14T09:08:56Z BAT a4:f4:c2:0b:7e:9f syn p=1.000
Xong: 1200 giây, 647292 gói IPv4, 1 cảnh báo, suy luận 0.42 ms/giây, chạy 0.6 s
```

Để chạy bằng TFLite, đổi thành `--model Model/holdout_float32.tflite`.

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
./build/bin/iot_guard --model Model/holdout_float32.onnx \
    --pcap capture/pcap --ct-log capture/ct --follow --stats 10 \
    --not-device a4:f4:c2:0b:93:05 --drop-mac <MAC laptop>
```

Định dạng log conntrack: mỗi khối bắt đầu bằng `#BEGIN seq=... t=<giây unix> ...` (file `conntrack_snapshots.txt` của bộ dữ liệu, đọc thẳng được) hoặc `#TS <giây unix>`, và kết thúc bằng `#END`. Nội dung khối là nguyên văn các dòng của `/proc/net/nf_conntrack`. Khối thiếu `#END` hoặc thiếu thời điểm chụp bị bỏ. Có thể chèn thêm khối `#ARP <ts>` ... `#END`, chứa nguyên văn `/proc/net/arp`, để đổi IP sang MAC cho thiết bị chưa thấy trong pcap. Xem `Incl/ct_log.h`.

> Hai lệnh phía router ở trên chưa được thử trên router thật.

Dừng: nhấn Ctrl+C một lần để ngừng đọc và xử lý nốt dữ liệu đã đọc; nhấn lần hai để thoát ngay.

### 4.4. Tùy chọn

| Tùy chọn | Mặc định | Ý nghĩa |
|---|---|---|
| `--model FILE` | (bắt buộc) | Mô hình: `.onnx` chạy bằng ONNX Runtime, `.tflite` chạy bằng TensorFlow Lite |
| `--pcap FILE\|DIR` | (bắt buộc) | File pcap, hoặc thư mục chứa nhiều file pcap |
| `--ct-log FILE\|DIR` | không | Log conntrack. Không có thì các bộ đếm `ct_*` được đếm từ gói UDP trong pcap |
| `--follow` | tắt | File vẫn đang được ghi: chờ dữ liệu mới, tự sang file mới |
| `--idle-exit S` | 0 (không) | Follow: dừng khi pcap không có dữ liệu mới trong S giây |
| `--latest` | tắt | Thư mục: bỏ các file cũ, bắt đầu từ file mới nhất |
| `--ct-timeout S` | 3 | Follow: thời gian tối đa chờ conntrack của một giây; quá thì dùng số đếm từ pcap |
| `--stats S` | 0 (tắt) | Follow: in thống kê mỗi S giây |
| `--k N` | 3 | Số giây liên tiếp bị dự đoán là tấn công thì bật cảnh báo |
| `--min-pps N` | 10 | Chỉ bật cảnh báo flood khi tốc độ từ N gói/giây trở lên (mục 5.3). Không áp dụng cho quét mạng và dò mật khẩu. 0 = tắt |
| `--lan CIDR` | `192.168.1.0/24` | Mạng LAN |
| `--router-ip IP` | `192.168.1.1` | IP router (để bỏ phiên SSH quản trị) |
| `--not-device MAC` | | MAC không phải thiết bị IoT: router, máy điều khiển, máy nạn nhân. Lặp lại được |
| `--drop-mac MAC` | | Bỏ mọi gói tới/từ MAC này. Lặp lại được |
| `--keep-router-ssh` | tắt | Không bỏ phiên SSH vào router |
| `--flow-state-ttl S` | 600 | Quên trạng thái một luồng sau S giây im lặng (giới hạn bộ nhớ) |
| `--device-idle S` | 3600 | Ngừng theo dõi thiết bị im lặng quá S giây |
| `--threads N` | 1 | Số luồng chạy mô hình |
| `--no-xnnpack` | tắt | TFLite không dùng delegate XNNPACK |

### 4.5. Đầu ra và mã thoát

**stdout** chỉ chứa sự kiện cảnh báo, mỗi dòng một sự kiện:

```
2026-12-14T03:48:29Z BAT c4:2c:7b:14:3e:15 udp p=0.996     <- bật: thời điểm (UTC, giờ router), MAC, loại, xác suất
2026-12-14T03:52:10Z TAT c4:2c:7b:14:3e:15                 <- tắt
```

Tên loại in ra:

| Tên | Ý nghĩa | Mô hình |
|---|---|---|
| `syn`, `icmp`, `udp` | Flood ra ngoài LAN | mọi bản |
| `scan` | Quét mạng LAN, không phân biệt kiểu | v3, v4 |
| `ping_sweep` | Quét ping: tìm máy nào đang bật (fping) | v5 |
| `scan_syn` | Quét cổng TCP bằng gói SYN tự dựng (`nmap -sS`) | v5 |
| `scan_connect` | Quét cổng TCP bằng kết nối thường (`nmap -sT`) | v5 |
| `scan_udp` | Quét cổng UDP (`nmap -sU`) | v5 |
| `brute` | Dò mật khẩu: kết nối lặp lại tới một cổng đăng nhập (hydra telnet) | v5 |

Nếu thiết bị chuyển sang loại tấn công khác khi cảnh báo đang bật (ví dụ quét xong rồi flood), có thêm một dòng `BAT` với loại mới, không có `TAT` ở giữa.

**stderr** chứa:

- một dòng khởi động;
- dòng `[stats] <giây mới nhất>, trễ <s>, <số thiết bị>` nếu có `--stats`;
- một dòng `Xong:` tổng kết;
- dòng `Chú ý:`, chỉ khi dữ liệu vào có vấn đề: giây thiếu conntrack, khối conntrack hỏng hoặc đến trễ, bản ghi pcap bị cắt dở.

| Mã thoát | Ý nghĩa |
|---|---|
| 0 | Chạy xong, kể cả khi dừng bằng Ctrl+C lần 1 |
| 1 | Lỗi: không nạp được mô hình, không thấy đầu vào, file pcap hỏng, mô hình lỗi |
| 2 | Sai tham số (in hướng dẫn) |
| 130 | Ctrl+C lần 2 |

### 4.6. Chép mô hình v5 vào sau khi train

Không phải build lại hay sửa code: chép đè file trong `Model/` rồi chạy như cũ. Chỉ chép sau khi `evaluate_model.ipynb` cho kết quả đạt. Chạy từ thư mục gốc dự án:

```bash
V5=Output_Model/smarthome_v5/models_aug
# TensorFlow Lite: float32, int8 (kèm μ, σ) và thông tin mô hình, do quantize_model.ipynb tạo
cp $V5/int8/holdout_float32.tflite $V5/int8/holdout_int8.tflite $V5/int8/quant_info.json Code/C++/Model/
# ONNX: các notebook không tạo file này, phải đổi từ .keras (cần gói tf2onnx)
python -c "import keras; keras.models.load_model('$V5/holdout.keras').export('/tmp/tcn_v5', format='tf_saved_model')"
python -m tf2onnx.convert --saved-model /tmp/tcn_v5 --opset 17 --output Code/C++/Model/holdout_float32.onnx
```

- Đừng dùng `model.export(..., format="onnx")` của Keras: file tạo ra bị thừa đầu vào (μ, σ của lớp chuẩn hóa) và chương trình từ chối.
- Thay cả ba file mô hình cùng lúc, để không lẫn v5 với v4. `quant_info.json` chỉ để người đọc, chương trình không dùng.
- Mô hình CNN-LSTM: đổi `models_aug` thành `models_cnn_lstm`.
- Muốn quay lại v4: lấy lại các file cũ bằng `git checkout -- Code/C++/Model`, nếu chưa commit file mới.
- Kích thước không khớp bản nào thì chương trình dừng với mã 1 và in kích thước của file cùng các kích thước chạy được.

---

## 5. Cách hoạt động

### 5.1. Thiết bị và traffic được đếm

- **Thiết bị** được xác định bằng MAC. Chiều đi là gói có MAC nguồn là thiết bị; chiều về là gói unicast có MAC đích là thiết bị.
- 23 đặc trưng về flood chỉ đếm traffic **ra ngoài LAN**. 9 đặc trưng LAN chỉ đếm traffic tới máy khác **trong LAN**, kể cả router. Multicast và broadcast không được tính.
- Trước khi đếm, chương trình bỏ:
  - gói tới/từ `--drop-mac`;
  - phiên SSH vào router;
  - các MAC `--not-device`, không bao giờ được coi là thiết bị.

  Đây là hàm `split_directions` của notebook.
- Chỉ xử lý gói IPv4 và gói hỏi ARP, kể cả có VLAN. Một MAC chỉ được coi là thiết bị khi đã có gói IPv4. Gói ICMP báo lỗi lấy cổng từ header bên trong, giống tshark.

### 5.2. Đặc trưng (mỗi thiết bị, mỗi giây)

- **Nhánh A (pcap), 16 đặc trưng ra ngoài LAN:** `pkts_out`, `bytes_out`, `pkts_in`, `avg_size_out`, `syn_out`, `syn_share`, `rst_share`, `synack_per_syn`, `icmp_echo_out`, `echo_share`, `reply_per_echo`, `udp_out`, `udp_reply_ratio`, `top1_share`, `n_dst_ip`, `newflow_share`.
- **Nhánh A (pcap), 4 đặc trưng LAN,** đếm số thứ khác nhau trong 60 giây gần nhất:
  - `lan_targets`: số đích (IP, giao thức, cổng) mà thiết bị gửi SYN hoặc UDP tới.
  - `lan_refused`: số đích trong đó đã từ chối bằng TCP RST hoặc ICMP unreachable. Chỉ tính khi thiết bị vừa gõ vào đúng đích đó, để máy *bị* quét không trông như máy đang quét.
  - `lan_refused_share`: tỉ lệ từ chối, chia cho ít nhất 5 đích.
  - `lan_arp`: số IP mà thiết bị hỏi bằng ARP, để thấy quét ping vào các IP không có máy.
- **Nhánh A (pcap), 5 đặc trưng LAN thêm ở v5,** để tách các kiểu quét và nhận ra dò mật khẩu:
  - `lan_udp`, `lan_udp_refused`: riêng số đích UDP trong `lan_targets` và `lan_refused`.
  - `lan_raw_syn`: số đích (IP, cổng) nhận gói SYN "thô" trong 60 giây gần nhất, tức là có header TCP dưới 32 byte. `nmap -sS` tự dựng gói với header 24 byte, còn hệ điều hành gửi 32–40 byte.
  - `login_same`, `login_all`: số kết nối trong **600 giây** gần nhất tới đích đăng nhập được gõ nhiều nhất, và tới mọi đích đăng nhập. Đích đăng nhập là cổng TCP 21, 22, 23, 2222, 2323, 3389, 5900 của máy trong LAN. Một kết nối là một bộ (IP đích, cổng đích, cổng nguồn), nên gói SYN gửi lại không bị đếm thêm. Bộ nhớ dài 10 phút vì dò mật khẩu có khi chỉ một kết nối mỗi phút.
- **Nhánh B (conntrack, UDP), 7 đặc trưng:**
  - Luồng chưa có trả lời: `ct_unrep_pps`, `ct_unrep_flows`, `ct_top1_share`, `ct_new_flows`.
  - `ct_oneway_pps`: gói ra của các luồng **gần như một chiều** (trong 10 bản chụp gần nhất, gói vào dưới 1/10 gói ra). Khác `[UNREPLIED]`, dấu hiệu này không mất khi máy chủ thỉnh thoảng trả lời.
  - `ct_udp_out_pps`, `ct_udp_reply_ratio` (cắt ở 2): tổng gói UDP ra và tỷ lệ gói vào/ra của mọi luồng, kể cả stream camera, video, họp trực tuyến.

Chương trình luôn tính cả 32. Mô hình cũ nhận ít hơn (v3, v4: 20 + 7; v2: 16 + 7; v1: 16 + 4 đặc trưng) vẫn chạy được: chương trình chỉ đưa vào các đặc trưng đầu của mỗi nhánh.

Luồng là bộ (IP đích, giao thức, cổng nguồn, cổng đích). Luồng được tính là mới nếu im lặng quá 30 giây. Công thức giống `data_processing.ipynb` trong `Code/NoteBook/`.

### 5.3. Mô hình và luật cảnh báo

- **Cửa sổ:** nhánh A lấy 10 giây cuối (10×25; v3, v4: 10×20), nhánh B lấy 30 giây cuối (30×7).
- **Khởi động:** một thiết bị cần đủ **30 giây liên tiếp** mới bắt đầu được dự đoán. Nếu mất một giây, việc đếm bắt đầu lại.
- **Lớp** (argmax của softmax): `normal`, `syn`, `icmp`, `udp`, `ping_sweep`, `scan_syn`, `scan_connect`, `scan_udp`, `brute`. Mô hình v3, v4 chỉ có 5 lớp, lớp cuối là `scan`.
- **Bật cảnh báo:** khi có đủ hai điều kiện:
  - `k` giây liên tiếp (mặc định 3) đều bị dự đoán là tấn công;
  - điều kiện riêng của lớp:
    - `syn`, `icmp`, `udp`: tốc độ flood trung bình 3 giây cuối đạt ít nhất `--min-pps` (mặc định 10 gói/giây). Chỉ đếm đúng loại gói của lớp được dự đoán: gói SYN, ICMP echo, hoặc gói UDP của các luồng một chiều (`ct_oneway_pps`).
    - quét mạng (`ping_sweep`, `scan_syn`, `scan_connect`, `scan_udp`, hoặc `scan` của v3, v4): cả `k` giây đều là quét, **kiểu nào cũng được**. Nhờ vậy mô hình phân vân giữa hai kiểu quét không làm mất cảnh báo; loại in ra là kiểu của giây thứ `k`. Không xét tốc độ, vì quét mạng chỉ gửi 0,2–4 gói/giây.
    - `brute`: cả `k` giây đều là `brute`. Không xét tốc độ.
- **Vì sao có ngưỡng cho flood:** mô hình nhạy với cả vài gói SYN mỗi giây không được trả lời, nên hay báo nhầm khi điện thoại, laptop thử kết nối tới một máy chủ không phản hồi. Đổi lại, flood dưới 10 gói/giây không được báo.
- **Tắt cảnh báo:** ở giây đầu tiên được dự đoán là `normal`. Tốc độ tụt xuống dưới `--min-pps` không làm tắt cảnh báo đang bật.
- **Đổi loại:** khi cảnh báo đang bật mà thiết bị bị dự đoán là loại tấn công khác đủ `k` giây liên tiếp **đúng một lớp** và (nếu là flood) đạt `--min-pps`, chương trình báo loại mới. Nhờ vậy một thiết bị quét mạng rồi chuyển sang flood không bị cảnh báo quét che mất. Bốn kiểu quét là bốn lớp khác nhau, nên đổi hẳn từ kiểu này sang kiểu kia cũng được báo lại.
- **Lô:** mọi thiết bị trong cùng một giây được chạy chung một lần qua mô hình.

### 5.4. Đường ống 5 luồng pthread

```
T1 pcap_reader  ─┐ lô gói (1024)
                 ├──► q_in ──► T3 aggregator ──► q_rows ──► T4 inference ──► q_out ──► T5 output
T2 ct_reader    ─┘ bản chụp       bộ đếm theo giây,        Detector + mô hình       in cảnh báo
                                  ghép conntrack           (chỉ luồng này dùng      (stdout)
                                  vào đúng giây            mô hình)
luồng chính: chờ Ctrl+C bằng sigtimedwait, in thống kê
```

- **Hàng đợi:** giữa các luồng là hàng đợi có giới hạn (256 phần tử; mutex và 2 condition variable). Khi luồng sau chậm, luồng đọc file phải chờ, nên bộ nhớ không tăng mãi.
- **Tín hiệu:** SIGINT và SIGTERM bị chặn ở mọi luồng; chỉ luồng chính nhận, bằng `sigtimedwait`. Vì vậy không có hàm xử lý tín hiệu chạy chen vào giữa các luồng khác.
- **Thời gian:** lấy từ timestamp của router trong dữ liệu (gói pcap, dòng `#BEGIN`/`#TS`), không lấy từ đồng hồ laptop. Nhờ vậy phát lại nhanh và chạy thật đi cùng một đường code, và đồng hồ laptop lệch so với router cũng không ảnh hưởng.
- **Ghép conntrack:** phần tăng giữa bản chụp `ts_{k-1}` và `ts_k` được gán cho các giây `floor(ts_{k-1}) .. floor(ts_k)-1`. Nếu mất bản chụp ở giữa thì chia đều, tối đa cho 60 giây.
- **Thiếu conntrack:** một giây không có số liệu conntrack (mất bản chụp, trễ quá `--ct-timeout`, log đã hết) thì các bộ đếm `ct_*` lấy từ gói UDP trong pcap.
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
| `ct_log.h/.cpp` | Tách log conntrack thành từng bản chụp (`#BEGIN` hoặc `#TS`) và bảng ARP (`#ARP`), đếm khối hỏng | `CtLogParser` (`feed`, `drop_partial`), `CtSnapshot` |
| `conntrack.h/.cpp` | Từ một bản chụp bảng conntrack, tính phần tăng `packets=` hai chiều của từng luồng UDP ra ngoài LAN, thành 7 bộ đếm `ct_*` theo IP nguồn | `ConntrackPoller::poll_stream`, `CtCounters` |
| `flow_window.h` | Số gói ra/vào của một luồng trong 10 nhịp gần nhất, để biết luồng có một chiều không | `FlowWindow` |
| `packet_parser.h/.cpp` | Tách trường từ frame Ethernet: VLAN, IPv4, TCP/UDP/ICMP, ICMP lỗi, gói hỏi ARP | `parse_ethernet_frame` |
| `features.h/.cpp` | Bộ đếm theo (thiết bị, giây), theo dõi luồng, bảng đích LAN trong 60 giây, bảng kết nối đăng nhập trong 600 giây, tính 32 đặc trưng; giây được đóng theo dòng thời gian của gói | `FeatureExtractor` (`on_packet`, `advance_to`, `flush`, `touch_device`), `SecondCounters`, `compute_features` |
| `model.h/.cpp` | Giao diện chung của mô hình; `load` chọn bộ chạy theo đuôi file | `Model` (`load`, `predict`, `engine`), `ModelOptions` |
| `model_onnx.cpp` | Chạy file `.onnx` bằng ONNX Runtime: tìm 2 đầu vào theo tên (`pcap`, `conntrack`), đọc và ghi thẳng vào bộ nhớ của `Detector` | `OnnxModel` |
| `model_tflite.cpp` | Chạy file `.tflite` bằng TensorFlow Lite: tìm 2 đầu vào theo tên, đổi kích thước lô, chuẩn hóa đầu vào nếu file có kèm μ, σ, tự lượng tử hóa nếu tensor là int8, tắt log INFO | `TfliteModel`, `Norm` |
| `detector.h/.cpp` | Lịch sử 30 giây của từng thiết bị, ghép cửa sổ, chạy mô hình theo lô, luật k giây, ngưỡng gói/giây và đổi loại cảnh báo | `Detector::process_second`, `Prediction`, `class_name` |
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
| Bộ nhớ của các đặc trưng LAN (phải bằng `MEMORY` trong `data_processing.ipynb`) | 60 s | `FeatureExtractor::kLanMemory` |
| Bộ nhớ của `login_same`, `login_all` (phải bằng `LOGIN_MEMORY`) | 600 s | `FeatureExtractor::kLoginMemory` |
| Header TCP ngắn hơn mức này thì gói SYN là "thô" (phải bằng `RAW_SYN_HDR`) | 32 byte | `FeatureExtractor::kRawSynHeader` |
| Cổng đăng nhập (phải bằng `LOGIN_PORTS`) | 21, 22, 23, 2222, 2323, 3389, 5900 | `FeatureExtractor::is_login_port` |
| Số giây tối đa để chia phần tăng conntrack | 60 | `pipeline.cpp` |
| Số bản chụp vẫn nhớ một luồng conntrack không thấy (bảng đôi khi bị đọc sót dòng) | 60 | `ConntrackPoller::kKeepMissing` |

---

## 7. Kết quả kiểm tra (x86)

**Chưa có kết quả nào của mô hình v5.** Các bảng về tỉ lệ phát hiện và báo nhầm dưới đây là của v4 trở về trước.

Kiểm tra phần code đọc được v5 (2026-12-29):

| Kiểm tra | Kết quả |
|---|---|
| Mô hình cũ (v4 `.tflite` và `.onnx`, v3 int8, v1) trên code mới so với code cũ, 24 phiên, 406.640 dự đoán mỗi mô hình | Cảnh báo, xác suất và mọi dòng in ra trùng 100% (trừ thời gian chạy) |
| 8 bộ đếm LAN và đăng nhập so với cách đếm độc lập bằng tshark và Python, 14 phiên, 254.522 giây × thiết bị | Trùng 100% |
| 8 bộ đếm đó so với bản chạy thử của `data_processing.ipynb` v5, 136 phiên không giả lập offload, 3.178.669 giây × thiết bị | Trùng 100% |
| Mô hình thử 25 đặc trưng, 9 lớp so với Keras, 20.000 cửa sổ | Cùng lớp 100%, xác suất lệch nhiều nhất 1,9e-6 (`.tflite`), 1,4e-6 (`.onnx`) |
| Mô hình thử int8 (có μ, σ trong file) so với TFLite int8 trong Python | Trùng từng bit |

### 7.0. Mô hình v4 float32 (2026-12-28, đang dùng)

Cùng luật báo như v3. Các số dưới đây đo trên dữ liệu không dùng để train.

| | v4 float32 | v3 float32 |
|---|---|---|
| Dữ liệu ở nhà: lượt flood / lượt quét mạng bị báo | 33/33, 49/49 | 33/33, 49/49 |
| Dữ liệu ở nhà: đợt báo nhầm, tập test (26,9 giờ × thiết bị) | 21 | 51 |
| Dữ liệu ở nhà: đợt báo nhầm, phiên ngày khác (288 giờ × thiết bị) | 9 | 2 |
| Dữ liệu ngoài: SYN flood / ICMP flood bị báo | 134/136, 17/18 | 67/136, 10/18 |
| Dữ liệu ngoài: quét mạng trong lab bị báo | 376/425 | 415/425 |

- **Dữ liệu ngoài** lấy từ các bộ công khai và một lab quét mạng, không tính UDP. Khi giả lập router bật offload, báo nhầm `scan` của hai bản ngang nhau (40 và 36 đợt trong 24.222 giờ × thiết bị).
- **v4 bỏ sót nhiều bài quét chỉ 7 cổng hơn v3**, vì chúng giống lúc điện thoại mở xem camera (mục 9).
- **ONNX so với TFLite:** chạy 18 phiên (7 flood, 6 quét mạng, 5 bình thường), cảnh báo trùng nhau 18/18 phiên, kể cả xác suất in ra. So với Keras trên 1.290.276 cửa sổ: cùng lớp dự đoán 100%, xác suất lệch nhiều nhất 2,8e-6. Đọc file đang ghi (`--follow`) cũng ra cảnh báo giống đọc file đã ghi xong. AddressSanitizer và UBSan trên 3 phiên không có lỗi.
- **Đối chiếu với notebook** trên 16 phiên, 164.013 giây × thiết bị: 164.001 cùng lớp dự đoán. Phiên nào notebook giả lập offload rồi mới train thì phải so với bản C++ có giả lập tương tự.

### 7.1. Mô hình v3 (2026-12-23)

Phát lại 126 phiên của bộ dữ liệu, với `--ct-log` ở phiên có conntrack mỗi giây. Bảng dưới chỉ gồm phần **không dùng để train hay chọn mô hình** (tập test và các phiên thu ngày khác, 326 giờ × thiết bị bình thường):

| | v3 float32 | v3 int8 | v2 int8 (bản trước) |
|---|---|---|---|
| Lượt flood bị báo đúng loại | 33/33 | 33/33 | 33/33 |
| Lượt quét mạng bị báo | 49/49 | 49/49 | không có lớp này |
| Đợt báo nhầm, tập test (25,5 giờ) | 11 | 16 | 31 |
| Đợt báo nhầm, phiên ngày khác (300,6 giờ) | 2 | 2 | 20 |

- **Độ trễ flood:** 2 giây ở tập test. Các phiên thu ngày khác bắt đầu ghi đúng lúc flood bắt đầu, nên trễ 31 giây do phải chờ đủ 30 giây khởi động.
- **Độ trễ quét mạng** (int8): trung vị 26 giây và lớn nhất 63 giây ở phiên ngày khác.
- **Báo nhầm ở tập test** gần như đều là `udp` từ một laptop trong một phiên.
- **8 phiên UDP flood cũ** không nằm trong bảng, vì không có conntrack mỗi giây nên không đo được UDP. Trong đó có 2 camera bị báo nhầm `scan` (float32: 2 đợt, int8: 4 đợt), xem mục 9.

Đối chiếu với notebook:

| Kiểm tra | Kết quả |
|---|---|
| Xác suất int8 và float32 so với TFLite/Keras trong Python, 1.137.798 cửa sổ | Cùng lớp dự đoán 100%. Thêm 89 cửa sổ ở đầu phiên chỉ có trong notebook, vì C++ chưa nhận gói nào để biết IP thuộc máy nào |
| 3 bộ đếm LAN so với `lan_counters` của notebook, 1.577.408 giây × thiết bị | Lệch 1 dòng (gói có timestamp lùi) |
| Mô hình v2 chạy trên code mới so với code cũ, 3.228.759 dự đoán | Xác suất và cảnh báo trùng 100% |
| `--follow` khi pcap (có xoay file) và conntrack đang được ghi, nhanh gấp 40 lần | 8.559/8.559 dự đoán trùng với chế độ đọc file |
| Ghép phiên quét với phiên SYN flood của cùng một gateway | `BAT scan`, rồi `BAT syn` 4 giây sau khi flood bắt đầu |
| AddressSanitizer, UBSan trên 3 phiên; 3 triệu frame ngẫu nhiên vào `parse_ethernet_frame` | Không có lỗi |

### 7.2. Kiểm tra trước đó, với mô hình v1 và v2

| Kiểm tra | Kết quả |
|---|---|
| C++ int8 so với Python TFLite int8, 117.828 cửa sổ holdout | Trùng từng bit, Macro-F1 0,999425 |
| C++ float32 so với Keras, 117.828 cửa sổ | \|Δp\| ≤ 6e-7, cùng argmax 100% |
| Phát lại pcap gốc của 55 phiên, so với notebook | 792.834/792.851 dòng bộ đếm khớp (17 dòng lệch do gói có timestamp lùi ≤ 3 ms); 613.556/613.556 cửa sổ cùng argmax |
| `--follow` khi pcap và conntrack đang được ghi (nhanh gấp 60 lần, có xoay file, ghi nửa bản ghi) | Trùng với chế độ đọc file đã ghi xong; 0 bản chụp đến trễ |
| `--ct-log` với log nội suy của phiên UDP | 1.200/1.200 giây dùng conntrack; cả hai camera tấn công bị cảnh báo `udp` |
| Kiểm thử đơn vị (hàng đợi 2 luồng, file đang ghi + xoay file, log conntrack hỏng) | 76/76 đạt |
| Sau khi dọn code | Cảnh báo trên 4 phiên trong `Data/` và phiên UDP có `--ct-log` trùng với bản trước |
| 2026-12-22: 13 phiên có conntrack thật mỗi giây (12 DoS, S5), đọc thẳng `conntrack_snapshots.txt` | 27/27 máy tấn công bị cảnh báo đúng loại, 0 báo nhầm (int8 và float32) |
| 2026-12-22: 7 bộ đếm conntrack so với `read_conntrack` của notebook trên 13 phiên đó | Trùng 100% số dòng |
| 2026-12-22: chọn ngưỡng 10 gói/giây trên 68 phiên (mô hình v2) | Đợt báo nhầm trên phiên cũ giảm từ 71 xuống 9, không mất phát hiện nào |

Các công cụ dùng cho những phép kiểm tra này (`model_check`, `unit_tests`, `check_model.py`, `check_pcap_replay.py`) đã được bỏ khỏi thư mục khi dọn code.

Tốc độ một cửa sổ, 1 luồng (đo với mô hình 4 đặc trưng):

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
    -DTFLITE_ENABLE_XNNPACK=OFF \
    -DIOTGUARD_ONNX=OFF
cmake --build build-openwrt -j$(nproc) --target iot_guard
```

- `TFLITE_ENABLE_XNNPACK=OFF` là bắt buộc với MIPS; với ARM64 có thể để `ON`.
- `IOTGUARD_ONNX=OFF` vì ONNX Runtime không có bản dựng sẵn cho musl. Trên router dùng file `.tflite`.

Trên router chỉ cần thêm gói `libstdcpp`. Chưa build thử bằng SDK thật.

---

## 9. Hạn chế và điểm chưa kiểm chứng

1. **Chưa chạy trên router hoặc với dữ liệu trực tiếp từ router.** Tốc độ và RAM ở trên đo trên x86.
2. **Conntrack thật mỗi giây mới được thử trên file đã ghi sẵn**, chưa thử với `--follow` khi router đang gửi. Flood UDP mà máy chủ trả lời từ 10% số gói trở lên vẫn bị bỏ sót, vì luồng không còn được tính là một chiều (mục 5.2).
3. **Camera có thể bị báo nhầm `scan` (v3, v4) khi điện thoại mở xem camera trong LAN.** Lúc đó camera gửi UDP dò đường tới nhiều cổng của điện thoại và bị từ chối, giống quét cổng. Mô hình v4 đã học thêm cảnh này nên bớt nhầm (40 xuống 10 đợt trong hai phiên thu ngày 2026-12-28), nhưng chưa hết, và đổi lại dễ bỏ sót các bài quét chỉ khoảng 7 cổng.
4. **Laptop chạy phần mềm điều khiển từ xa (TeamViewer)** có thể bị báo nhầm `udp`.
5. **Dò mật khẩu:** v4 trở về trước không nhận ra dò mật khẩu telnet chậm (khoảng một kết nối mỗi phút). v5 có lớp `brute` cho việc này, nhưng chưa có kết quả đo. Dù mô hình nào, dò mật khẩu SSH vào **router** cũng không thấy được, vì phiên SSH vào router bị bỏ trước khi đếm (trừ khi dùng `--keep-router-ssh`).
6. **PPE làm thiếu gói trong pcap** của các luồng đã offload. Dữ liệu train lấy từ `capture.pcap` trên `br-lan`, nên cần bắt gói ở cùng vị trí, với cùng cấu hình offload.
7. **Chỉ có IPv4**; gói IPv6 bị bỏ, giống notebook.
8. **Gói có timestamp lùi** qua ranh giới giây được cộng vào giây đang mở (lệch 0,002% dòng so với notebook, không đổi dự đoán).
