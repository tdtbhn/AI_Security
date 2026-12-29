# iot_guard (bản chạy trên router)

Chương trình C++ chạy trên router OpenWrt, theo dõi từng thiết bị trong mạng LAN và báo khi một thiết bị:

- **flood ra ngoài LAN** bằng gói SYN, ICMP hoặc UDP (thiết bị bị lợi dụng để tấn công máy khác);
- **quét mạng LAN** (dò máy và cổng của các thiết bị khác). Mô hình v5 nói rõ quét ping, quét cổng SYN, connect hay UDP; mô hình v4 chỉ báo chung là quét mạng;
- **dò mật khẩu** của máy khác trong LAN, tức kết nối lặp lại nhiều lần tới cổng đăng nhập như telnet, SSH (chỉ có ở mô hình v5).

> **Mô hình trong `model/` hiện vẫn là v4.** Mã nguồn đã chạy được cả v4 và v5, tự nhận ra bản nào từ kích thước đầu vào và đầu ra. Cách thay bằng v5 sau khi train nằm ở [mục 6](#thay-mô-hình-v5).

Chương trình tự bắt gói trên `br-lan` và đọc bảng conntrack của kernel, rồi đưa số liệu mỗi giây vào một mô hình TCN chạy bằng ONNX Runtime. Nó chỉ báo ra màn hình, không tự chặn thiết bị.

```text
25/12 11:00:54  [GOM DỮ LIỆU]    theo dõi 9 thiết bị, 444 gói/giây
25/12 11:01:14  [BÌNH THƯỜNG]    theo dõi 11 thiết bị, 408 gói/giây
25/12 11:01:18  [TẤN CÔNG]       aa:bb:cc:dd:ee:01 (192.168.1.50) flood ICMP, 150 gói/giây, độ tin cậy 100%
25/12 11:01:24  [ĐANG TẤN CÔNG]  aa:bb:cc:dd:ee:01 (192.168.1.50) flood ICMP | theo dõi 11 thiết bị, 475 gói/giây
25/12 11:01:49  [HẾT TẤN CÔNG]   aa:bb:cc:dd:ee:01 (192.168.1.50) flood ICMP, kéo dài 31 giây
```

Phần tính toán lấy từ [Code/C++](../C++/README.md), bản chạy trên máy tính với dữ liệu đã thu. Bản này thêm phần lấy đầu vào trực tiếp trên router. Mô hình được train bằng các notebook trong [Code/NoteBook](../NoteBook).

## 1. Chạy nhanh

Cần có toolchain của router trước, xem [mục 5](#5-build).

**Bước 1: build và chép lên router** (gõ trên máy tính)

```bash
cd Code/Deploy
scripts/push.sh
```

**Bước 2: chạy** (gõ trên máy tính)

```bash
ssh -t root@192.168.1.1 /tmp/iot_guard
```

Nếu đã đăng nhập SSH vào router thì chỉ cần gõ:

```bash
/tmp/iot_guard
```

Không cần tham số nào. Nhấn Ctrl+C để dừng. Chi tiết ở [mục 6](#6-đẩy-lên-router-và-chạy).

## 2. Cách hoạt động

```text
 br-lan ────► T1 bắt gói ───────┐
                                ├─► T3 gom theo giây ──► T4 mô hình + luật báo ──► T5 in cảnh báo
 conntrack ─► T2 chụp bảng ─────┘
```

T1 đến T5 là năm luồng pthread, nối nhau bằng hàng đợi có giới hạn. Luồng chính chỉ chờ Ctrl+C và in dòng trạng thái.

Với mỗi giây dữ liệu:

1. **Đếm.** T3 đếm gói của từng thiết bị (xác định theo MAC) và ghép với phần tăng của bảng conntrack trong giây đó.
2. **Đổi thành 32 đặc trưng.** 25 đặc trưng đếm từ gói: 16 về gói đi ra và vào từ Internet, 7 về việc dò các máy trong LAN (trong 60 giây gần nhất), 2 về kết nối tới cổng đăng nhập trong LAN (trong 10 phút gần nhất). 7 đặc trưng UDP lấy từ conntrack.
3. **Ghép cửa sổ.** Mô hình nhận 10 giây cuối của các đặc trưng đếm từ gói và 30 giây cuối của 7 đặc trưng conntrack. Mô hình v4 chỉ nhận 20 cột đầu trong 25 cột.
4. **Dự đoán.** Mỗi thiết bị được xếp vào một trong 9 lớp: bình thường, 3 lớp flood, 4 lớp quét, dò mật khẩu. Mô hình v4 có 5 lớp: bình thường, 3 lớp flood, quét mạng.
5. **Áp luật báo.** Báo khi 3 giây liên tiếp đều bị dự đoán là tấn công, và thêm điều kiện của từng nhóm:
   - **Flood:** ít nhất 10 gói/giây.
   - **Quét mạng:** cả 3 giây đều là quét, không cần cùng một kiểu quét. Không xét tốc độ, vì quét gửi rất ít gói.
   - **Dò mật khẩu:** cả 3 giây đều là dò mật khẩu. Không xét tốc độ.

   Đang báo mà thiết bị chuyển sang kiểu khác thì báo lại khi đủ 3 giây liên tiếp đúng kiểu mới. Đợt tấn công kết thúc ở giây đầu tiên được dự đoán là bình thường.

**30 giây đầu chưa báo được gì.** Mô hình cần đủ 30 giây dữ liệu của một thiết bị. Thiết bị mới vào mạng cũng phải chờ như vậy.

**Vì sao phải đọc cả conntrack.** Router chuyển phần lớn luồng qua đường tăng tốc (offload), nên các gói đó không xuất hiện trên `br-lan`. Trong một lần đo 56 giây, `br-lan` chỉ thấy khoảng 10% số gói UDP đi ra Internet. Bảng conntrack vẫn đếm đủ. Một phiên flood UDP đã thu được báo 5 lần khi có conntrack, và không được báo lần nào khi chỉ dùng gói bắt được.

## 3. Cấu trúc thư mục

```text
Code/Deploy/
├── inc/            header (.h), có mô tả từng hàm
├── src/            mã nguồn (.cc); chương trình bắt đầu từ main.cc
├── model/          mô hình (.onnx: v4, đang dùng; .tflite: v4 float32, v3 int8) và quant_info.json (tên lớp, tên đặc trưng)
├── docs/           sơ đồ (.drawio), vẽ theo mô hình v5: 25 đặc trưng pcap, 9 lớp
├── scripts/        build.sh, push.sh
├── cmake/          cấu hình CMake để build ONNX Runtime, TensorFlow Lite cho router
├── Makefile
├── build/          [sinh ra khi build] file .o và chương trình
├── build-onnx/     [sinh ra khi build] thư viện ONNX Runtime
├── build-tflite/   [sinh ra khi build với ENGINE=tflite] thư viện TensorFlow Lite
└── thirdparty/     [sinh ra khi build] mã nguồn ONNX Runtime v1.23.2 (và TensorFlow v2.20.0), tự tải về
```

Bốn thư mục cuối đã nằm trong `.gitignore` của repo.

## 4. Các module

Mỗi module là một nhóm chức năng, gồm file `inc/<tên>.h` và file `src/<tên>.cc`. Mô tả từng hàm, tham số và giá trị trả về nằm trong file `.h`, viết theo chuẩn Doxygen. Module gồm nhiều phần thì hai file chia phần giống nhau, có dòng kẻ `// ------ Tên phần ------` ở đầu mỗi phần.

[src/main.cc](src/main.cc) đọc tham số, nạp mô hình, khởi động đường ống rồi chờ đến khi dừng. Nên đọc file này trước, sau đó đến [pipeline.h](inc/pipeline.h).

### Đầu vào

| Module | Việc làm |
| --- | --- |
| [live_input](inc/live_input.h) | Chạy trực tiếp trên router. T1: bắt gói trên `br-lan`. T2: chụp bảng conntrack mỗi giây, đọc bảng ARP mỗi 10 giây. Giữ thời gian chạy đều khi đồng hồ router bị chỉnh |
| [file_input](inc/file_input.h) | Đọc dữ liệu đã thu. T1: đọc pcap. T2: đọc log conntrack. Đọc được cả thư mục và file đang ghi thêm |

### Từ gói tin tới cảnh báo

| Module | Việc làm |
| --- | --- |
| [packet](inc/packet.h) | Kiểu dùng chung cho MAC, IPv4 và gói tin; lấy MAC, IP, cổng, cờ TCP... từ một frame Ethernet |
| [conntrack](inc/conntrack.h) | Tính số gói UDP mới giữa hai lần chụp bảng conntrack, nhận ra luồng gần như chỉ gửi một chiều; tách log conntrack dạng văn bản |
| [features](inc/features.h) | Đếm gói theo từng thiết bị, từng giây, rồi đổi các số đếm thành 32 đặc trưng |
| [model](inc/model.h) | Nạp và chạy mô hình. Mỗi chương trình có một bộ chạy, chọn lúc build: [model_onnx.cc](src/model_onnx.cc) (mặc định) hoặc [model_tflite.cc](src/model_tflite.cc). Mô hình float32 đã nằm sẵn trong chương trình |
| [detector](inc/detector.h) | Ghép cửa sổ, gọi mô hình và áp luật báo |

### Đường ống năm luồng

| Module | Việc làm |
| --- | --- |
| [pipeline](inc/pipeline.h) | Tạo, nối và dừng năm luồng. T4: chạy detector cho từng giây. T5: đưa kết quả cho phần in cảnh báo |
| [aggregator](inc/aggregator.h) | T3: gom gói và conntrack theo giây, quyết định khi nào một giây đã đủ dữ liệu |
| [pipeline_data](inc/pipeline_data.h) | Những thứ các luồng dùng chung: cấu hình, dữ liệu trong hàng đợi, số liệu thống kê và lỗi |
| [threading](inc/threading.h) | Lớp bọc pthread, hàng đợi có giới hạn, chờ Ctrl+C |

### Giao tiếp với người dùng

| Module | Việc làm |
| --- | --- |
| [options](inc/options.h) | Đọc tham số dòng lệnh, in hướng dẫn |
| [log](inc/log.h) | In sự kiện tấn công, trạng thái định kỳ và tổng kết |

## 5. Build

**Cần có trên máy build** (đã thử trên Ubuntu 26.04, cmake 4.2.3, g++ 15.2):

- `make`, `git`, `g++` và `cmake` 3.28 trở lên;
- toolchain OpenWrt `aarch64_cortex-a53`, GCC 13.3.0, musl. Toolchain không nằm trong repo;
- Internet và khoảng 2 GB đĩa cho lần build đầu.

**Chỉ đường dẫn tới toolchain.** `SDK_DIR` là thư mục `staging_dir` của OpenWrt, chứa hai thư mục con `toolchain-aarch64_cortex-a53+neon-vfpv4_gcc-13.3.0_musl` và `target-aarch64_cortex-a53+neon-vfpv4_musl`. Giá trị mặc định trong [Makefile](Makefile) là đường dẫn trên máy người viết, nên trên máy khác bạn cần đặt lại:

```bash
export SDK_DIR=/đường/dẫn/staging_dir
scripts/build.sh
```

Lần đầu, script tự tải và build ONNX Runtime, mất khoảng 15–30 phút. Máy ít RAM thì chạy trước `make onnx JOBS=4`, vì mỗi tiến trình biên dịch có thể cần tới 1,5 GB. Những lần sau chỉ biên dịch file đã sửa. Kết quả là `build/iot_guard`, khoảng 17 MB. Chỉ cần chép một file này lên router vì mô hình đã nằm bên trong.

Muốn gọi `make` trực tiếp:

| Lệnh | Kết quả |
| --- | --- |
| `make onnx` | Thư viện ONNX Runtime. Các lệnh build khác tự gọi bước này nếu chưa có |
| `make` | `build/iot_guard_debug`, chưa strip, khoảng 28 MB, giữ trên PC để gỡ lỗi |
| `make strip` | `build/iot_guard`, bản chép lên router |
| `make STATIC=1` | `build/iot_guard_static`, chưa strip, không cần thư viện nào của router |
| `make clean` | Xóa kết quả build, giữ lại ONNX Runtime và TensorFlow Lite |
| `make ENGINE=tflite strip` | `build/iot_guard_tflite`, khoảng 5 MB, chạy mô hình `.tflite` bằng TensorFlow Lite |

Thêm `-j$(nproc)` để build nhanh hơn. Nếu đổi sang toolchain khác, hãy xóa `build/`, `build-onnx/` và `build-tflite/` rồi build lại từ đầu.

## 6. Đẩy lên router và chạy

### Đẩy lên router

```bash
scripts/push.sh                      # router mặc định: root@192.168.1.1
scripts/push.sh root@192.168.1.2     # router khác
```

Script build trước, rồi chép chương trình vào `/tmp/iot_guard` và hỏi mật khẩu router một lần. File cũ chỉ bị thay khi file mới đã chép đủ. Nếu chương trình đang chạy, hãy dừng rồi chạy lại để dùng bản mới.

### Chạy

Từ máy tính:

```bash
ssh -t root@192.168.1.1 /tmp/iot_guard
```

Hoặc khi đã đăng nhập SSH vào router:

```bash
/tmp/iot_guard
```

- **Dừng:** nhấn Ctrl+C một lần, chương trình xử lý nốt dữ liệu rồi in tổng kết. Nhấn lần hai để thoát ngay. Cần `-t` để Ctrl+C tới được chương trình trên router.
- **Router khởi động lại:** `/tmp` nằm trong RAM nên file mất, phải chạy lại `scripts/push.sh`. Chương trình chưa tự chạy cùng router.
- **Quyền:** phải chạy bằng root để bắt gói.
- **Bộ đếm conntrack phải bật.** Nếu đang tắt, chương trình dừng ngay và in lệnh cần chạy: `sysctl -w net.netfilter.nf_conntrack_acct=1`.
- **Tài nguyên:** ước tính khoảng 60 MB RAM khi theo dõi khoảng 10 thiết bị, chưa đo trên router. Bản TFLite đo trên router khoảng 15 MB; chạy giả lập trên PC, bản ONNX dùng nhiều hơn khoảng 40–45 MB.

### Thay mô hình v5

Làm sau khi đã train xong và `evaluate_model.ipynb` cho kết quả đạt. Gõ trên máy tính, ở thư mục gốc của repo:

```bash
V5=Output_Model/smarthome_v5/models_aug

# Bản mặc định (ONNX). Các notebook không tạo file .onnx, phải đổi từ .keras; cần tensorflow và tf2onnx
python3 -c "import keras; keras.models.load_model('$V5/holdout.keras').export('/tmp/tcn_v5')"
python3 -m tf2onnx.convert --saved-model /tmp/tcn_v5 --opset 17 --output Code/Deploy/model/holdout_float32.onnx

# Bản TFLite (ENGINE=tflite): hai file do quantize_model.ipynb tạo
cp $V5/int8/holdout_float32.tflite $V5/int8/holdout_int8.tflite Code/Deploy/model/
```

- Mô hình nằm bên trong chương trình, nên phải build và đẩy lại bằng `scripts/push.sh`. Muốn thử trước khi build thì chép file `.onnx` lên router rồi chạy `/tmp/iot_guard --model FILE`.
- Đừng dùng `export(..., format="onnx")` của Keras: file tạo ra có thêm đầu vào thừa nên chương trình không nhận.
- `model/quant_info.json` chỉ để người đọc, chương trình không dùng. Nhớ sửa cho khớp với mô hình mới.
- Mô hình sai kích thước thì chương trình dừng ngay với mã 1.

## 7. Đọc log

| Nhãn | Ý nghĩa | Ghi ra |
| --- | --- | --- |
| `[TẤN CÔNG]` | Một thiết bị vừa bị phát hiện, hoặc đổi sang kiểu tấn công khác | stdout |
| `[HẾT TẤN CÔNG]` | Đợt tấn công vừa kết thúc, kèm thời gian kéo dài | stdout |
| `[GOM DỮ LIỆU]` | Chưa thiết bị nào đủ 30 giây dữ liệu, chưa phát hiện được | stderr |
| `[BÌNH THƯỜNG]` | Đang phát hiện, không có tấn công | stderr |
| `[ĐANG TẤN CÔNG]` | Có tấn công chưa kết thúc, kèm danh sách thiết bị | stderr |
| `[CHÚ Ý]` | Có vấn đề: rơi gói, không đọc được conntrack, model bị lỗi, xử lý chậm, không nhận được gói nào, hoặc giờ router vừa đổi | stderr |

- Ba dòng trạng thái `[GOM DỮ LIỆU]`, `[BÌNH THƯỜNG]`, `[ĐANG TẤN CÔNG]` in mỗi 10 giây. Nếu model lỗi suốt 10 giây đó thì chỉ có dòng `[CHÚ Ý]`, vì không biết mạng có bình thường không.
- Giờ trong log theo múi giờ của router. Đó là giờ của giây dữ liệu, sớm hơn lúc dòng hiện ra khoảng 1 giây.
- `độ tin cậy` là xác suất mô hình gán cho kiểu tấn công đó.

Tên kiểu tấn công trong log:

| Lớp của mô hình | Tên in ra | Mô hình |
| --- | --- | --- |
| `syn`, `icmp`, `udp` | `flood SYN`, `flood ICMP`, `flood UDP`, kèm số gói mỗi giây | v4, v5 |
| `scan` | `quét mạng LAN` | v4 |
| `ping_sweep` | `quét ping LAN` | v5 |
| `scan_syn` | `quét cổng LAN (SYN)` | v5 |
| `scan_connect` | `quét cổng LAN (connect)` | v5 |
| `scan_udp` | `quét cổng LAN (UDP)` | v5 |
| `brute` | `dò mật khẩu` | v5 |

Chỉ lưu các sự kiện tấn công (gõ trên router): `/tmp/iot_guard 2>/dev/null >/tmp/tan_cong.log`

| Mã thoát | Ý nghĩa |
| --- | --- |
| 0 | Kết thúc bình thường, kể cả khi dừng bằng Ctrl+C |
| 1 | Lỗi: không nạp được mô hình, không mở được đầu vào, hoặc lỗi trong lúc chạy |
| 2 | Sai tham số (dòng đầu nêu rõ sai ở đâu), hoặc dùng `--help` |
| 130 | Thoát ngay do nhấn Ctrl+C lần hai |

## 8. Tùy chọn dòng lệnh

Không cần tùy chọn nào để chạy trực tiếp. Các tùy chọn hay dùng:

| Tùy chọn | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `--drop-mac MAC` | | Bỏ qua hoàn toàn một máy, ví dụ máy điều khiển thử nghiệm. Lặp lại được |
| `--not-device MAC` | MAC của router | Không coi MAC này là thiết bị cần theo dõi. Lặp lại được |
| `--k N` | 3 | Số giây tấn công liên tiếp để báo |
| `--min-pps N` | 10 | Tốc độ tối thiểu để báo flood, tính bằng gói/giây. 0 = tắt điều kiện này |
| `--stats S` | 10 | In trạng thái mỗi S giây. 0 = tắt, khi đó cũng mất cảnh báo rơi gói và xử lý chậm |
| `--iface TÊN` | `br-lan` | Interface để bắt gói |
| `--lan CIDR` | `192.168.1.0/24` | Dải địa chỉ LAN |
| `--router-ip IP` | `192.168.1.1` | IP của router. Phiên SSH vào địa chỉ này không được tính |
| `--model FILE` | float32 có sẵn | Dùng mô hình `.onnx` khác (bản TFLite: `.tflite`) |

Router dùng dải địa chỉ khác thì phải đặt cả `--lan` và `--router-ip`. Xem mọi tùy chọn bằng `--help`.

**Chạy lại dữ liệu đã thu.** Chương trình cũng đọc được file pcap và log conntrack (gõ trên router, sau khi chép dữ liệu lên):

```bash
/tmp/iot_guard --pcap /tmp/capture.pcap --ct-log /tmp/ct.log --not-device <MAC của router>
```

- File phải là pcap thường (không phải pcapng), bắt trên `br-lan`.
- Định dạng log conntrack và lệnh để ghi log nằm trong [conntrack.h](inc/conntrack.h), phần `CtLogParser`. Thiếu `--ct-log` thì có thể bỏ sót flood UDP.
- Khi đọc file, chương trình không tự biết MAC của router nên cần `--not-device`.
- Khi đọc file đã ghi xong, chương trình không in dòng trạng thái định kỳ, chỉ in sự kiện tấn công và tổng kết. Chạy lại cùng dữ liệu luôn cho cùng kết quả.

## 9. Giới hạn đã biết

Mọi số đo dưới đây có từ trước khi có mô hình v5. Chưa có số đo nào cho v5.

- **Có báo nhầm.** Mô hình v4 (28/12/2026) báo nhầm quét mạng 10 lần trong hai phiên mở app xem camera thu ngày 28/12/2026; mô hình v3 trước đó nhầm 40 lần. Nguyên nhân nằm ở mô hình.
- **Có thể bỏ sót bài quét chỉ khoảng 7 cổng**, vì nó giống lúc mở app xem camera. Trên dữ liệu thử bên ngoài, v4 phát hiện 376/425 bài quét, v3 415/425.
- **Khả năng phát hiện mới được đo trên dữ liệu đã thu.** Chương trình tìm ra 27/27 thiết bị tấn công trong 12 phiên flood ngày 21/12/2026. Chưa rõ các phiên này có nằm trong dữ liệu train không, và chưa có phép đo tương tự khi chạy trực tiếp trên router.
- **Không báo ngay lập tức.** Cần ít nhất 3 giây tấn công liên tiếp. Trên dữ liệu đã thu, SYN flood từ nhiều thiết bị cùng lúc mất 8–33 giây mới được báo.
- **Dò mật khẩu chỉ được nhận ra trong LAN và ở các cổng 21, 22, 23, 2222, 2323, 3389, 5900** (cần mô hình v5). Không tính SSH vào router. Chương trình đếm số kết nối, không đọc nội dung, nên thử nhiều mật khẩu trong cùng một kết nối vẫn chỉ tính là một. Số đếm nhớ 10 phút, nên cảnh báo có thể còn kéo dài sau khi việc dò đã dừng.
- **Gần như không thấy quét mạng giữa hai thiết bị Wi-Fi.** Với cấu hình Wi-Fi hiện tại của router, gói giữa hai máy Wi-Fi không đi qua `br-lan` và cũng không vào conntrack. Chỉ còn thấy các gói hỏi ARP.
- **Không báo flood vào máy trong LAN**, flood dưới 10 gói/giây, và flood UDP mà phía nhận trả lời từ 10% số gói trở lên.
- **Chỉ xét IPv4.**
- **Một giây có thể thiếu conntrack**, ví dụ giây đầu, giây cuối, hoặc khi đọc bảng bị lỗi. Khi đó số gói UDP được đếm từ gói bắt được, nên có thể thấp hơn thực tế. Dòng tổng kết ghi số giây bị thiếu nếu nhiều hơn 2.
- **Thiết bị có hai địa chỉ IP** chỉ được tính số liệu conntrack của một địa chỉ.
