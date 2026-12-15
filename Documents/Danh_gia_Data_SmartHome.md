# Đánh giá bộ dữ liệu Data_SmartHome cho bài toán phát hiện DoS

> Ngày đánh giá: 15/12/2026
> Dữ liệu: `Data/Raw/Data_SmartHome/` (`dataset_dos/`, `dataset_normal/`, bản gốc `dataset.zip`)
> Tài liệu liên quan: `Documents/Tong_hop_tien_xu_ly_va_mo_hinh.md` (pipeline GRU cũ, bài toán chiều vào)
> Pipeline v1 cho bài toán này: `Code/NoteBook /` (xem mục 7)

## 1. Mục tiêu và các quyết định đã thống nhất

| # | Nội dung | Trạng thái |
|---|---|---|
| Q1 | **Bài toán:** phát hiện **thiết bị IoT trong nhà (camera, gateway) đang tấn công ra một server bên ngoài** (SYN / ICMP / UDP flood). Bài toán xét theo **thiết bị nguồn**, không phải "IP trong LAN bị tấn công" như pipeline cũ. | Đã chốt |
| Q2 | **UDP lấy từ conntrack, không lấy từ pcap.** Trên router thật, luồng UDP bị flow offload (PPE) nên CPU không thấy gói. Bộ dữ liệu cố ý phản ánh đúng điều này. Việc UDP flood không có trong pcap **không phải lỗi**. | Đã chốt |
| Q3 | **Dùng hai gateway vật lý khác nhau:** .44 (MAC `a4:f4:c2:0b:73:de`) và .14 (MAC `a4:f4:c2:0b:7e:9f`). Đây là chủ ý, không phải lỗi. | Đã xác nhận |
| Q4 | **Khi chia dữ liệu leave-one-device-out, gộp .14 và .44 thành một thiết bị "gateway".** Nếu không, mô hình được test trên một gateway "mới" thực ra vẫn là cùng một model, với cùng firmware và cùng hành vi (xem 4.5). | Quy tắc bắt buộc |
| Q5 | **Một mô hình, hai nhánh đầu vào, 4 lớp** (normal / syn / icmp / udp). Nhánh A lấy bộ đếm từ pcap; nhánh B lấy chuỗi UDP chưa có phản hồi theo kiểu conntrack. Kiến trúc là TCN nhân quả. | Đã chốt |
| Q6 | **Flood UDP ở nhánh B là nội suy** từ hai snapshot conntrack, đánh dấu bằng cờ `ct_synthetic`. Cờ này **không bao giờ** là đầu vào mô hình. Kết quả lớp UDP chỉ là **kiểm tra pipeline** cho tới khi có R2. | Đã chốt |
| Q7 | **Flood nội suy phải có nhiễu thực tế:** dao động, mất gói, nghẽn rồi xả thành xung. | Đã chốt |
| Q8 | **Train bằng Keras/TensorFlow** (giống các project BLDC), dùng hết 88 core CPU. Sau đó **lượng tử hóa int8** để chạy trên router, và đánh giá so sánh float32 với int8. | Đã chốt |

## 2. Tổng quan dữ liệu

| Tập | Số phiên | Tổng thời lượng | Ngày bắt thật (theo timestamp pcap) |
|---|---|---|---|
| Normal | 31 | 983 phút (≈ 16,4 giờ) | 02/12 → 09/12 |
| DoS | 24 | 420 phút (≈ 7 giờ) | **chỉ một ngày 14/12**, 01:36 → 10:51 UTC |

Mỗi phiên có các file sau:

- `capture.pcap`: bắt trên `br-lan` trước NAT, snaplen 256.
- `capture_ppe.pcap`: bắt trên `dev1`, chỉ chứa luồng offload, sau NAT, phía WAN. File này lẫn khoảng 90 MAC lạ của mạng phía trên.
- `conntrack_start.txt` và `conntrack_end.txt`: **chỉ hai lần chụp**, đầu và cuối phiên.
- `conntrack_ppe.csv`: chênh lệch bộ đếm giữa hai lần chụp, chia cho thời lượng phiên. Mỗi luồng chỉ có **một giá trị trung bình cho cả phiên**.
- `manifest.json`, `tcpdump.log`.

Các kịch bản Normal gồm: S1 yên tĩnh, S2 cả nhà ở nhà, S3 vắng nhà, S4 làm việc tại nhà, S5 giải trí, S6 giờ cao điểm, S7 thiết bị ra vào mạng, S8 camera có sự kiện, CL1 ghép camera mới, CL2 mất Wi‑Fi, CL3 rút nguồn, CL6 đổi cấu hình.

Các kịch bản DoS:

| Mã | Nội dung |
|---|---|
| A1 / A4 | UDP flood, 1 hoặc nhiều máy tấn công |
| A2 / A5 | ICMP flood, 1 hoặc nhiều máy |
| A3 / A6 | SYN flood, 1 hoặc nhiều máy |
| A8 | "stealth" (SYN dạng xung) |

Nạn nhân trong mọi phiên là `10.20.0.2`: cổng 514/udp, 8080/tcp, hoặc ICMP.

## 3. Quá trình kiểm tra

1. **Đọc INDEX, manifest, device_map** của cả hai tập và so khớp với nhau.
2. **Trích trường gói** từ cả 110 file pcap bằng tshark: thời gian, MAC, IP, giao thức, cổng, cờ TCP, loại ICMP, độ dài khung, TTL.
   ```bash
   tshark -n -r capture.pcap -T fields -E separator=, \
     -e frame.time_relative -e eth.src -e eth.dst -e ip.src -e ip.dst -e ip.proto \
     -e tcp.srcport -e tcp.dstport -e tcp.flags -e udp.srcport -e udp.dstport \
     -e icmp.type -e frame.len -e ip.ttl
   ```
3. **Thống kê theo phiên:** số gói tới nạn nhân, tốc độ mỗi giây, thời điểm gói đầu và gói cuối, nguồn tấn công, kích thước gói, TTL, traffic nền.
4. **Đối chiếu pcap với conntrack:** pcap thiếu UDP, nên kiểm tra luồng tới `10.20.0.2:514` trong `conntrack_*`.
5. **Đối chiếu ngày:** so ngày trong tên thư mục và manifest với timestamp thật trong pcap.
6. **Phân tích theo thiết bị nguồn**, sau khi chốt Q1: tính traffic ra ngoài LAN của từng camera và gateway trong lúc tấn công và lúc bình thường.
7. **So sánh hai gateway** .14 và .44, sau khi chốt Q3.

## 4. Kết quả

### 4.1 UDP chỉ có trong conntrack (đúng thiết kế, xem Q2)

- Cả 8 phiên A1 và A4 có **0 gói** tới `10.20.0.2` trong cả `capture.pcap` và `capture_ppe.pcap`.
- `conntrack_ppe.csv` có luồng `→ 10.20.0.2:514` ở trạng thái `[UNREPLIED]`, tốc độ **50 gói/giây** (các phiên ghi ngày 12‑07) hoặc **100 gói/giây** (các phiên ghi ngày 12‑14) cho mỗi máy tấn công.
- So sánh UDP trong conntrack:

| | UDP không có phản hồi, tốc độ cao nhất | UDP nặng nhất |
|---|---|---|
| DoS (A1, A4) | 50–100 gói/giây | chính luồng flood, không có phản hồi |
| Normal | ≤ 0,2 gói/giây | STUN/WebRTC `:3478` 189–627 gói/giây, QUIC 72 gói/giây, **có phản hồi** |

→ Đặc trưng quyết định là **tỉ lệ phản hồi**, không phải tốc độ.

**Phần còn thiếu để dùng được UDP:**

- conntrack chỉ có 2 lần chụp mỗi phiên, nên chưa có chuỗi theo giây;
- flood đã chạy khoảng **20–25 giây trước khi tcpdump bắt đầu** (lúc chụp đầu tiên, luồng đã có 1 082–2 580 gói);
- chưa biết PPE đồng bộ bộ đếm về conntrack thường xuyên đến đâu.

### 4.2 Toàn bộ DoS được bắt trong một buổi sáng

- Tên thư mục và manifest ghi các ngày 07/12, 08/12, 14/12, nhưng timestamp pcap cho thấy **cả 24 phiên được bắt liên tục ngày 14/12**, mỗi phiên cách nhau 1–2 phút. Các "rep" vì vậy không phải lặp lại ở những ngày khác nhau.
- `tcpdump.log` của cả 55 phiên đều trỏ tới tên phiên hoặc ngày khác với thư mục chứa nó.
- `conntrack_start` của một phiên còn chứa luồng tồn dư của phiên tấn công ngay trước. Ví dụ: `SYN_SENT .14 → 10.20.0.2:8080` xuất hiện trong phiên A1.

### 4.3 "Server ngoài" thực ra vẫn nằm trong LAN

- `10.20.0.2` là IP phụ gắn trên **laptop_02** (MAC `50:bb:b5:e9:ae:30`, cắm cùng br-lan). `device_map` ghi MAC nạn nhân là `99:AA:BB:00:00:02`, đây là giá trị giữ chỗ, không phải MAC thật.
- Traffic đi từ LAN vào router rồi quay lại LAN, **không qua WAN và không qua NAT**: trong conntrack, `reply_dst` vẫn là IP của camera.
- Hệ quả:
  - **Mỗi gói tấn công bị bắt hai lần trên br-lan**: một bản từ MAC máy tấn công (TTL 64), một bản từ MAC router `a4:f4:c2:0b:93:05` (TTL 63). Tốc độ trong pcap vì thế bị đếm gấp đôi.
  - Hành vi offload trên đường LAN → WAN thật có thể khác với đường quay vòng này.
  - Đích là IP private và chỉ xuất hiện trong phiên DoS, nên lộ nhãn nếu dùng danh tính đích làm đặc trưng.

### 4.4 Đặc điểm traffic tấn công (sau khi khử bản sao)

| Vector | Tốc độ mỗi máy tấn công | Dấu hiệu |
|---|---|---|
| ICMP | 50 hoặc 100 echo request/giây | kích thước cố định 106 B |
| SYN | khoảng 103 gói/giây (12‑07/08) hoặc khoảng 200 gói/giây (12‑14) | **SYN ra ≈ RST ra**. Server trả SYN-ACK, kernel camera gửi RST. Ví dụ camera_02 trong A6_rep1: 60 877 SYN và 59 312 RST. Không giả mạo IP nguồn, đúng với IoT nằm sau NAT. |
| UDP | 50 hoặc 100 gói/giây (conntrack) | một luồng 5-tuple cố định, không có phản hồi |

Tấn công **bắt đầu ngay từ giây 0 và phủ cả phiên**, nên không có đoạn chuyển từ bình thường sang tấn công.

### 4.5 Hai gateway (.14 và .44)

| | .44 (`…73:de`), 29 phiên Normal | .14 (`…7e:9f`), 24 phiên DoS |
|---|---|---|
| Traffic nền | khoảng 0,4 gói/giây, cao nhất 5–8 gói/giây | khoảng 0,4 gói/giây, cao nhất 4–7 gói/giây |
| Đích chính | DNS `8.8.8.8`, broadcast `255.255.255.255:41234` (10 giây/lần), NTP | **giống hệt** |

- Hai máy cùng model và cùng hành vi, nên được coi là **một loại thiết bị** (quy tắc Q4).
- .14 có traffic bình thường trong khoảng 13 phiên DoS mà nó không tấn công. Có thể dùng làm mẫu âm cho gateway ngay trong ngày tấn công.
- .44 không bao giờ tấn công, và .14 không bao giờ xuất hiện trong ngày Normal. Nếu mô hình được phép thấy danh tính thiết bị, nó sẽ học "máy .14 = tấn công". Đây thêm một lý do để gộp hai máy và không dùng MAC hoặc IP làm đặc trưng.
- Traffic bình thường của gateway **rất ít**, nên flood từ gateway tách ra rất dễ. Phần khó và đáng đo là camera.

### 4.6 Camera: cùng thiết bị có cả hai nhãn

| Thiết bị | Số phiên tấn công | Số phiên Normal | Không tấn công trong ngày DoS | UDP ra ngoài cao nhất lúc bình thường |
|---|---|---|---|---|
| camera_02 | 13 | 31 | 11 | **174 gói/giây** (P2P `14.238.45.x:32100`) |
| camera_04 | 12 | 26 | 12 | 96 gói/giây |
| camera_05 | 7 | 25 | 17 | 90 gói/giây |
| camera_06 | 5 | 25 | 19 | 90 gói/giây |

- Cùng một camera vừa có traffic bình thường vừa tấn công, nên mô hình phải học hành vi chứ không học danh tính thiết bị.
- Lúc bình thường, camera có UDP P2P **cao hơn cả UDP flood**. Đây là ca khó thật, và tốc độ đơn thuần không đủ để phân biệt.
- Cụ thể, trong `S3_away_rep2` camera_02 thực hiện **NAT hole punching**: gửi UDP 66 B tới **một IP ngoài, quét nhiều cổng liên tiếp** (khoảng 3 gói mỗi cổng). Mỗi đợt kéo dài 1–2 giây, đạt tới 174 gói/giây và **không có phản hồi trong cùng giây đó**. Các đợt lặp lại trong khoảng 12 giây. Nhìn theo từng giây, hành vi này giống UDP flood, nên bộ phát hiện cần điều kiện **kéo dài** (ví dụ duy trì ≥ 20–30 giây) chứ không quyết định trên một giây.
- Các luồng ngắn như vậy được tạo ra và hết hạn **giữa hai lần chụp conntrack**, nên không có trong `conntrack_ppe.csv`. Với dữ liệu hiện tại, tỉ lệ báo nhầm của luật UDP dựa trên conntrack **chưa kiểm chứng được** (cần R2).

### 4.7 Lỗi nhãn và metadata

| Phiên / file | Vấn đề | Xử lý |
|---|---|---|
| Manifest các phiên gateway tấn công | Ghi MAC máy tấn công là `73:de` (máy .44), nhưng pcap cho thấy máy tấn công là `7e:9f` (.14). Nếu gán nhãn theo MAC trong manifest, traffic tấn công của gateway sẽ thành Normal. | Gán nhãn theo MAC thật trong pcap kèm khung thời gian tấn công |
| `device_map.json` | Chỉ có một `gateway_01` cho cả hai máy. Nạn nhân mang MAC giữ chỗ. `laptop_03` có kiểu khác nhau giữa hai tập. | Tách `gateway_01` (.44) và `gateway_02` (.14). Ghi MAC thật của nạn nhân. |
| A8_stealth_gateway_rep2 | .14 gửi **0 gói** tới nạn nhân, tức là không có tấn công. Conntrack còn một luồng UDP 4,1 gói/giây từ camera_02. | Bỏ phiên, hoặc gán Normal cho .14 |
| A8_stealth_camera_rep1 | Ghi "pulsed" nhưng thực tế đều đặn khoảng 43 gói/giây | Sửa `attack_profile` thành `constant` |
| A3_dos_syn_camera_rep2_2026-12-07 | Flood khoảng 4,5 phút rồi gần như dừng (còn khoảng 3,5 gói/giây) | Chỉ gán nhãn tấn công cho đoạn có flood |
| A6_ddos_syn_rep2 | Cả 5 nguồn cùng giảm còn một nửa từ phút thứ 5 | Ghi chú lại, vẫn dùng được |
| A4_ddos_udp_rep2 | INDEX ghi 5 máy tấn công, conntrack chỉ có 2 (12‑07) hoặc 4 (12‑14) | Sửa INDEX |
| Manifest DoS | Ghi `background_normal: false`, nhưng thực tế có traffic của khoảng 13 MAC | Sửa manifest |
| Ghi chú trong manifest Normal | Mâu thuẫn với ID phiên (ví dụ `S1_quiet_rep1` ghi "rep2") | Sửa ghi chú |
| Máy .197 (Raspberry Pi, `dc:a6:32:c8:be:fe`) | Telnet vào camera; chỉ xuất hiện trong phiên DoS (máy điều khiển của lab) | Không dùng đặc trưng về traffic vào camera qua cổng 23 |

### 4.8 Capture thiếu một phần traffic Normal nặng

Các luồng lớn bị offload nên không có trong `capture.pcap`. Ví dụ:

- `CL2_wifiloss_rep3`: 28k gói trong pcap, 212k gói trong PPE;
- `S7_churn_rep5`: 40k gói trong pcap, 180k gói trong PPE.

Điều này nhất quán với Q2: những luồng này cũng phải lấy từ conntrack.

## 5. Hướng dẫn dùng dữ liệu hiện tại

1. **Đơn vị dữ liệu:** (MAC nguồn trong LAN, giây), cửa sổ T = 10.
2. **Nguồn đặc trưng:**
   - **SYN/ICMP:** đếm gói trên br-lan có `eth.src` là thiết bị. Lọc như vậy sẽ tự loại bản sao do router chuyển tiếp (MAC `a4:f4:c2:0b:93:05`, TTL 63).
   - **UDP và các luồng bị offload:** lấy từ conntrack, gom theo `orig_src`.
3. **Đặc trưng nên dùng** (không dùng IP, cổng hay MAC):
   - số gói và byte đi ra;
   - SYN ra, RST ra, tỉ lệ SYN-ACK nhận về;
   - ICMP echo request ra so với số reply nhận về;
   - tỉ lệ UDP không được phản hồi;
   - số luồng conntrack mới mỗi giây;
   - tỉ lệ traffic dồn vào đích lớn nhất, số đích khác nhau;
   - kích thước gói trung bình, độ ổn định của tốc độ.
4. **Gán nhãn** theo MAC thật trong pcap kèm khung thời gian tấn công, **không** theo MAC trong manifest (xem 4.7).
5. **Bỏ hoặc cắt** các phiên lỗi: A8_stealth_gateway_rep2 (bỏ hoặc gán Normal), A3_dos_syn_camera_rep2_2026-12-07 (chỉ lấy đoạn flood khoảng 4,5 phút đầu).
6. **Mẫu âm:** dùng cả phiên Normal lẫn **các thiết bị không tấn công trong phiên DoS**. Cách này giảm bớt lỗi "toàn bộ DoS ở cùng một ngày".
7. **Chia train/test:**
   - Chia **theo phiên** (GroupKFold), không chia ngẫu nhiên theo cửa sổ. Cửa sổ trong cùng phiên gần như giống hệt nhau, nên cỡ mẫu thực chỉ bằng khoảng số phiên.
   - **Leave-one-device-out:** mỗi lượt giữ lại một thiết bị để test. **Gộp .14 và .44 thành một thiết bị "gateway"**. Nếu không, mô hình được test trên một gateway "mới" thực ra vẫn là cùng một model, và kết quả tổng quát hóa sẽ bị thổi phồng.
8. **Thước đo:**
   - số lần báo nhầm trên mỗi thiết bị mỗi ngày (trên Normal);
   - độ trễ phát hiện (chỉ đo được sau khi bắt lại có thời điểm bắt đầu tấn công, xem mục 6);
   - **báo cáo riêng cho camera và gateway**, vì gateway quá dễ.

## 6. Yêu cầu cho lần bắt lại

| # | Yêu cầu | Lý do |
|---|---|---|
| R1 | Đặt server nạn nhân **phía WAN** (VPS, hoặc máy ở mạng 192.168.138.x) | Đi đúng đường NAT, offload và conntrack như thật; không còn gói bị bắt đôi; đích không còn là IP private chỉ có trong tấn công |
| R2 | **Ghi conntrack mỗi 1 giây**, có timestamp, cho **cả phiên Normal lẫn DoS** | Có chuỗi thời gian cho UDP và luồng offload. Đồng thời kiểm tra PPE đồng bộ bộ đếm thường xuyên đến đâu. |
| R3 | Mỗi phiên: 3–5 phút bình thường → tấn công → dừng → 3–5 phút bình thường, ghi timestamp chính xác. **Bật tcpdump và ghi conntrack trước khi bắt đầu tấn công.** | Có thời điểm bắt đầu tấn công để đo độ trễ phát hiện; thấy được các gói đầu trước khi luồng bị offload |
| R4 | Tấn công **trong lúc có traffic nền thật** (S4, S5, S6) | Gần với thực tế hơn |
| R5 | Đa dạng hóa: nhiều mức tốc độ, kích thước gói, cổng đích; UDP với **cổng ngẫu nhiên** (không bị offload, hiện trong pcap, làm phình bảng conntrack); flood tới cổng đóng (có ICMP unreachable); xung thật | Tránh mô hình chỉ học một quy tắc cố định |
| R6 | Bắt tấn công ở **nhiều ngày khác nhau**, xen với ngày Normal | Bỏ lỗi "tất cả DoS cùng một ngày" |
| R7 | Thêm ca khó: **xem camera từ xa qua 4G** (camera đẩy video ra cloud hoặc P2P); với gateway: cập nhật firmware, reboot, nhiều cảm biến cùng gửi sự kiện | Đây là các ca dễ báo nhầm nhất |
| R8 | Đưa máy điều khiển (.197) **ra ngoài vùng bắt gói**, hoặc điều khiển qua kênh khác | Bỏ tín hiệu telnet chỉ có trong phiên DoS |
| R9 | Giữ **ngày thật** trong tên phiên. Ghi **MAC thật** của máy tấn công và nạn nhân. Mỗi gateway một ID riêng. | Metadata đáng tin cậy |
| R10 | Nếu có thể, thêm IoT **khác hãng hoặc khác loại** (4 camera hiện tại cùng OUI `C4:2C:7B`) | Leave-one-device-out mới có ý nghĩa |

## 7. Pipeline v1 đã xây dựng

> Cập nhật 15/12/2026. Mọi notebook nằm trong `Code/NoteBook /` (tên thư mục có dấu cách ở cuối). Mọi kết quả nằm trong `Data/After_Process/smarthome_v1/`.

### 7.1 Thứ tự chạy

| # | Notebook / file | Việc làm | Đầu ra chính |
|---|---|---|---|
| 1 | `data_processing.ipynb` | Làm sạch, khử bản sao, gán nhãn, đếm theo (thiết bị, giây) | `counters_device_second.parquet`, `attack_events.csv`, `devices.csv`, `sessions_clean.csv`, `figures/` |
| 2 | `feature_extraction.ipynb` | Tính đặc trưng, cắt cửa sổ, chia dữ liệu | `features/windows.npz`, `windows_meta.parquet`, `splits.npz` |
| 3 | `train_model.ipynb` | Train TCN hai nhánh | `models/<split>.keras`, `pred_<split>.npz`, `train_config.json` |
| 4 | `quantize_model.ipynb` | Chuyển sang TFLite int8 | `models/int8/holdout_int8.tflite` (để triển khai), `pred_<split>.npz`, `quant_info.json` |
| 5 | `evaluate_model.ipynb` | Đánh giá; so sánh float32 với int8 | `evaluation/*.csv`, `evaluation/figures/` |
| – | `flood_noise.py` | Hàm tạo nhiễu cho flood UDP, dùng chung cho các bước 1, 3 và 5 | |

Thư viện: `pandas`, `numpy`, `pyarrow`, `scikit-learn`, `matplotlib`, `tshark` (CLI), `tensorflow`/`keras` 3. Môi trường Python: `/home/ubuntu/thangdh/python_env`.

### 7.2 Tiền xử lý (`data_processing.ipynb`)

- **Nguồn gói:** chỉ `capture.pcap` (br-lan, trước NAT). Trích bằng tshark, chỉ IPv4, lưu cache parquet theo phiên tại `_cache_pcap/` (khoảng 70 MB, có thể xóa).
- **Danh sách thiết bị:** gộp hai `device_map.json` và sửa các lỗi ở 4.7:
  - `gateway_01` đổi tên thành `gateway_44`; thêm `gateway_14` với MAC thật `…7e:9f`;
  - thêm router và RPi (.197) với loại `infra`;
  - cột `device_group` bằng `gateway` cho cả hai gateway (Q4);
  - MAC lạ được đặt tên `unknown_<6 ký tự cuối MAC>`.
- **Làm sạch:**
  - bỏ gói tới hoặc từ RPi .197 và SSH vào router;
  - **khử bản sao** (4.3): gói đi ra là gói có `eth_src` là thiết bị, gói đi vào là gói có `eth_dst` là thiết bị. Router và RPi không tính là thiết bị; trong phiên DoS, MAC laptop mang IP nạn nhân cũng không tính;
  - phân loại đích thành `local` (LAN, multicast, broadcast) hoặc `ext`. `10.20.0.2` được coi là đích ngoài.
- **Tìm tấn công từ bằng chứng**, không theo manifest:
  - **SYN/ICMP:** từ tốc độ theo giây tới nạn nhân. Ngưỡng là 25% × p95, với p95 ≥ 10 gói/giây.
  - **UDP:** từ các luồng tới nạn nhân trong conntrack, ánh xạ IP → MAC bằng pcap của chính phiên đó.
  - Kết quả: **45 sự kiện tấn công**, khớp với phụ lục (mục 8). A8_stealth_gateway_rep2 không có tấn công. Không có luồng UDP nào thiếu MAC.
- **Đếm theo (thiết bị, giây)**, điền 0 cho giây trống. Gồm 20 bộ đếm pcap (gói/byte ra–vào, SYN, RST, SYN‑ACK, ICMP echo/reply/unreachable, UDP, luồng mới, số đích, gói tới đích lớn nhất, traffic local) và 4 bộ đếm cho nhánh conntrack:
  - `ct_udp_unrep_pkts`, `ct_udp_unrep_flows`, `ct_udp_top1_pkts`, `ct_udp_new_flows`;
  - tính từ pcap theo cách conntrack hoạt động: một luồng UDP được coi là "chưa có phản hồi" cho tới khi có gói đầu tiên theo chiều ngược lại.
- **Gán nhãn:**
  - `normal` / `syn` / `icmp` / `udp` / `ignore`;
  - **±5 giây quanh lúc bắt đầu và kết thúc tấn công** là `ignore`;
  - với SYN/ICMP, toàn bộ khoảng từ gói đầu tới gói cuối tới nạn nhân (±5 giây) được gán `ignore` trước, rồi mới gán nhãn tấn công cho đoạn flood. Vì vậy phần đuôi yếu của A3_camera_12‑07 thành `ignore`;
  - luồng UDP tồn dư (A8) là `ignore`.
- **Flood UDP nội suy** (Q6, Q7):
  - với mỗi máy tấn công UDP, cộng vào nhánh conntrack một chuỗi bằng tốc độ trung bình của conntrack, cộng thêm nhiễu từ `flood_noise.py`;
  - nhiễu gồm: dao động với CV ngẫu nhiên 0,02–0,15 cho mỗi máy; mất 30–100% gói ở 3% số giây; nghẽn 1–5 giây ở 1% số giây rồi xả thành một xung;
  - các giây này có `ct_synthetic = 1`.

**Kết quả:**

| Nhãn | Số giây (thiết bị × giây) |
|---|---|
| normal | 747 955 |
| icmp | 16 550 |
| udp | 13 131 (trùng đúng với `ct_synthetic = 1`) |
| syn | 12 715 |
| ignore | 2 500 |

- Có **975 giây Normal có ≥ 20 gói/giây UDP chưa phản hồi**, cao nhất 1 307 gói/giây. Phần lớn do hole punching của thiết bị lạ, laptop, điện thoại và camera. Đây là ca khó thật cho nhánh B.
- Đã kiểm tra tốc độ tấn công: ICMP 50/100, SYN khoảng 102/203, A6_rep2 khoảng 53, A8_camera khoảng 42 gói/giây.

### 7.3 Đặc trưng và chia dữ liệu (`feature_extraction.ipynb`)

**Nhánh A, pcap:** 16 đặc trưng, cửa sổ T = 10 giây:
- **Đếm**, dạng `log1p`: `pkts_out`, `bytes_out`, `pkts_in`, `syn_out`, `icmp_echo_out`, `udp_out`, `n_dst_ip`.
- **Tỉ lệ:** `avg_size_out`, `syn_share`, `rst_share`, `synack_per_syn`, `echo_share`, `reply_per_echo`, `udp_reply_ratio`, `top1_share`, `newflow_share`.

**Nhánh B, conntrack:** 4 đặc trưng, cửa sổ T = 30 giây: `ct_unrep_pps`, `ct_unrep_flows`, `ct_top1_share`, `ct_new_flows`. Cửa sổ dài 30 giây để phân biệt flood kéo dài với đợt hole punching chỉ 1–2 giây.

**Quy tắc:**
- Không dùng IP, MAC, cổng, TTL hay loại thiết bị làm đặc trưng.
- Mẫu số của tỉ lệ là `max(x, 1)`. Ban đầu dùng `x + 1`, nhưng khi đó `top1_share` thành n/(n+1), thực chất là một đặc trưng khối lượng và cho AUC ≈ 1,0.
- Nhãn của cửa sổ là nhãn **giây cuối**. Cửa sổ không vắt qua khoảng trống, tức không qua các giây `ignore` hay ranh giới phiên.
- Cửa sổ Normal mà **cả hai nhánh toàn 0** chỉ giữ lại 10%, với `weight = 10`, để tính đúng số báo nhầm mỗi giờ.

**Kết quả:**
- 774 827 cửa sổ hợp lệ, giữ lại **626 281**.
- `X` có dạng (626281, 10, 16); `X_ct` có dạng (626281, 30, 4).
- Theo lớp: normal khoảng 585 nghìn, syn 12 367, icmp 16 028, udp 12 725.
- Theo loại thiết bị:

| Lớp | camera | gateway |
|---|---|---|
| syn | 8 891 | 3 476 |
| icmp | 11 993 | 4 035 |
| udp | 8 675 | 4 050 |

**Kiểm tra đặc trưng** (AUC của từng đặc trưng, chỉ tính trên các giây có traffic ở chính nhánh của đặc trưng đó):

| Quan sát | Ý nghĩa |
|---|---|
| `pkts_out` có AUC 1,00 với SYN và ICMP | **Đường tắt theo khối lượng:** mọi tấn công đều ≥ 42 gói/giây |
| `syn_out` có AUC 1,00 với SYN; `icmp_echo_out` có AUC 1,00 với ICMP | Đặc trưng đúng chức năng |
| Đặc trưng pcap so với UDP: AUC 0,50–0,65 | Đúng như mong đợi: flood UDP không đi qua pcap |
| `ct_unrep_pps` có AUC 0,99 với UDP; `ct_new_flows` 0,97 | Nhánh B gánh lớp UDP |
| Có 4 682 cửa sổ Normal từng có lúc ≥ 50 gói/giây UDP chưa phản hồi | Ca khó cho nhánh B |
| Chỉ dùng **độ trơn** của chuỗi đã tách được UDP khỏi Normal: AUC **1,000** khi chưa có nhiễu, **0,953** sau khi thêm nhiễu | Đường tắt do nội suy đã giảm nhưng chưa hết. Phần còn lại có thật: hole punching giật cục, flood thì đều |

**Chia dữ liệu** (đơn vị chia là phiên hoặc nhóm thiết bị, không bao giờ là cửa sổ):
- Phiên được gán vào 5 fold **theo từng lớp, kiểu "rắn"**. StratifiedGroupKFold không dùng được vì tạo ra fold không có SYN hoặc ICMP.
- `holdout`: fold 0 làm test, fold 1 làm val, fold 2–4 làm train. Tương ứng 35 / 10 / 10 phiên.
- `cv0`–`cv4`.
- `lodo_camera_02`, `lodo_camera_04`, `lodo_camera_05`, `lodo_camera_06`, `lodo_gateway`.
- Mọi fold đều có đủ 4 lớp.
- μ và σ được tính **chỉ trên tập train**, cho từng cách chia và từng nhánh.

### 7.4 Mô hình và huấn luyện (`train_model.ipynb`)

```
pcap      (10, 16) ─► Normalization ─► TCN 3 khối, dilation 1, 2, 4     ─► bước cuối ─┐
                                                                                         ├─► Dense 32 ─► softmax 4 lớp
conntrack (30, 4)  ─► Normalization ─► TCN 4 khối, dilation 1, 2, 4, 8  ─► bước cuối ─┘
```

**Kiến trúc:**
- Conv1D **nhân quả**, kernel 3, 32 kênh, LayerNormalization, residual, SpatialDropout 0,1.
- Vùng nhìn: nhánh A 15 giây, nhánh B 31 giây.
- Lớp `Normalization` nằm **trong** mô hình, nên mô hình nhận đặc trưng chưa chuẩn hóa.

**Cách train:**
- Hàm mất mát: cross-entropy, trọng số lớp `(n_normal / n_lớp)^0.5`.
- Optimizer Adam, **batch 256, LR 3e-4**. Ban đầu dùng batch 4096 và LR 2e-3, đã giảm theo yêu cầu.
- Dừng sớm theo macro‑F1 trên tập val (patience 5, tối đa 40 epoch).
- `cv*` và `lodo*` được train lại với cùng số epoch tốt nhất của holdout.
- Dùng hết 88 core (`set_intra_op_parallelism_threads`).

**Tăng cường dữ liệu**, mỗi epoch, tính lại từ bản gốc, chỉ trên tập train:

| Loại | Áp dụng cho | Cách làm |
|---|---|---|
| Nhiễu flood | cửa sổ UDP nội suy | `flood_noise` với CV 0,01–0,30, mất gói 0–8%, nghẽn 0–5%, tham số bốc riêng cho từng cửa sổ |
| Làm chậm | mọi cửa sổ tấn công, xác suất 50% | Chia các đặc trưng **đếm** cho k, với k từ 1 đến 16 theo thang log. Tốc độ sau khi chia không dưới 5 gói/giây. Các tỉ lệ giữ nguyên |

Mục đích là buộc mô hình học **hình thái** (tỉ lệ SYN, ICMP không có phản hồi, UDP một chiều kéo dài) thay vì "nhiều gói là tấn công", và không học thuộc hình dạng nhiễu của dữ liệu nội suy.

**Lần chạy thử đầu tiên** (batch 4096, LR 2e-3, chưa có tăng cường theo tốc độ): val macro‑F1 đạt 0,9993 ở epoch 1 và 0,9999 ở epoch 2. Đây **không phải overfit**, vì tập val là các phiên chưa từng thấy. Lý do là **bài toán trên bộ dữ liệu này quá dễ**: đường tắt khối lượng, chữ ký rõ của từng loại tấn công, và UDP là chuỗi nội suy. Val F1 vẫn có thể rất cao sau khi thêm tăng cường, vì tập val không bị biến đổi. Phải xem các bài kiểm tra ở 7.6 mới biết mô hình học được gì.

### 7.5 Lượng tử hóa int8 (`quantize_model.ipynb`)

- Dùng TFLite **full integer** (`TFLITE_BUILTINS_INT8`, bắt buộc). Nếu một phép tính không có bản int8, bộ chuyển đổi sẽ báo lỗi thay vì giữ phép tính đó ở float.
- **Đầu vào và đầu ra là float32**; bên trong là int8. Router chỉ cần đưa đặc trưng chưa chuẩn hóa vào.
- Giữ `Normalization` trong mô hình. Đặc trưng thô nằm trong [0, 12] và không âm, hợp với int8 hơn bản z-score có ngoại lai tới khoảng 24. Notebook có bảng kiểm tra mỗi đặc trưng còn bao nhiêu mức int8.
- Dữ liệu hiệu chỉnh: 500 cửa sổ mỗi lớp, lấy từ tập train, Normal chỉ lấy cửa sổ có traffic.
- Đã thử chuyển đổi một mô hình giả cùng kiến trúc: thành công, có các phép tính `CONV_2D`, `SPACE_TO_BATCH_ND` (cho dilation), `MEAN`/`RSQRT`/`SQUARED_DIFFERENCE` (cho LayerNorm), `FULLY_CONNECTED`, `SOFTMAX`.
- Notebook đo kích thước và thời gian suy luận 1 cửa sổ với 1 luồng, và lưu dự đoán int8 cho mọi split.
- Khi triển khai trên router, nên dùng `ai_edge_litert` hoặc `tflite-runtime` thay vì cài cả TensorFlow.

### 7.6 Đánh giá (`evaluate_model.ipynb`)

| Phần | Nội dung |
|---|---|
| 1 | Holdout: precision, recall, F1 từng lớp; ma trận nhầm lẫn; macro‑F1 4 lớp và 3 lớp thật |
| 2 | Như hệ thống cảnh báo (bật khi k = 1, 3, 5 giây liên tiếp): số giây và số đợt báo nhầm mỗi giờ mỗi thiết bị, số tấn công phát hiện được, độ trễ |
| 3 | Xác suất theo thời gian trong từng phiên tấn công |
| 4 | Kiểm định chéo `cv0`–`cv4`: trung bình ± độ lệch chuẩn |
| 5 | Leave-one-device-out: recall trên thiết bị chưa từng thấy |
| 6 | Đường tắt, chạy cả float32 và int8: **6a** flood UDP nhiễu mạnh hơn lúc train; **6b** tấn công chậm đi 1–32 lần; **6c** báo nhầm trên hole punching và traffic Normal ≥ 42 gói/giây |
| 7 | Báo nhầm theo loại thiết bị |
| 8 | **float32 so với int8**: Δ F1 từng lớp, số cửa sổ có dự đoán khác nhau, điểm tấn công của hai bản, so sánh trên mọi split, kích thước và tốc độ |

### 7.7 Hạn chế còn lại và việc tiếp theo

| # | Hạn chế | Hướng xử lý |
|---|---|---|
| L1 | Lớp UDP dùng flood **nội suy** nên chưa chứng minh được khả năng phát hiện thật | R2: ghi conntrack mỗi giây. Khi có, thay các giây `ct_synthetic = 1` bằng dữ liệu thật |
| L2 | **Không đo được độ trễ thật.** Các giây ở ranh giới là `ignore` và cửa sổ không vắt qua khoảng trống, nên mô hình chưa từng thấy cửa sổ đúng lúc tấn công vừa bắt đầu | R3: thu có đoạn bình thường trước tấn công; cắt cửa sổ liên tục qua lúc bắt đầu |
| L3 | Đường tắt khối lượng (mọi tấn công ≥ 42 gói/giây) | Đã thêm tăng cường làm chậm; kiểm tra bằng phần 6b. Cần R5: thu nhiều mức tốc độ thật |
| L4 | Độ trơn của flood nội suy vẫn tách được UDP (AUC 0,953) | Đã thêm nhiễu lúc tạo dữ liệu và lúc train; kiểm tra bằng phần 6a |
| L5 | Tập val và test quá dễ, F1 ≈ 1,0 không cho biết nhiều | Dựa vào leave-one-device-out, phần 6 và dữ liệu thu lại (R1–R7) |
| L6 | Chưa có bộ ghi conntrack thời gian thực trên router | Việc tiếp theo |

### 7.8 Kết quả chạy lần 1 (2026-12-15)

**Kết quả từ notebook:**

| Hạng mục | Kết quả |
|---|---|
| Train holdout | Epoch 1 val macro-F1 0,9997, epoch 2 đạt 1,0000. Dừng sớm ở epoch 7, chọn epoch 2. Mỗi epoch khoảng 55 s |
| Holdout test | Macro-F1 4 lớp 0,9998; 3 lớp thật 0,9997. Sai 2 cửa sổ Normal → SYN. Với k = 3: 0 đợt báo nhầm trong khoảng 40 giờ-thiết bị, phát hiện 4/4 đợt, trễ 2 s |
| CV 5 fold | Macro-F1 3 lớp thật 0,9996 ± 0,0008. Có 1 đợt báo nhầm (cv3) |
| LODO | Recall 1,0 cho cả 5 nhóm thiết bị (camera_05 UDP: 0,999). 0 đợt báo nhầm |
| 6a nhiễu UDP | Recall 1,0 ở mọi mức, kể cả mức "rất mạnh" |
| 6b chậm 1–32 lần | Recall 1,0 cho cả 3 lớp, float32 và int8 |
| 6c hard negative | 0 báo nhầm trên 443 cửa sổ UDP chưa trả lời ≥ 50 pps và 190 cửa sổ ≥ 42 pps |
| int8 so với float32 | Cùng dự đoán 99,998%. Có 2 cửa sổ Normal → SYN khác float32. Δ macro-F1 tối đa −0,0003 |
| Kích thước, tốc độ (x86, 1 luồng) | float32 TFLite 115 KB, 53 µs. int8 70 KB, **161 µs (chậm hơn float32 gấp 3)** |

**Phân tích thêm** (script chỉ đọc `windows.npz` và `pred_*.npz`):

- **Holdout test chỉ có 3 phiên tấn công** (SYN gateway 12-14, ICMP gateway 12-14, UDP A4 12-07). Con số holdout dựa trên rất ít sự kiện; CV đáng tin hơn.
- **Tốc độ tấn công chỉ có vài mức cố định.** ICMP và UDP chạy 50 hoặc 100 pps. SYN chạy 54, 103 hoặc 203 pps; stealth 42 pps. Normal có p95 = 4 pps.
- **Một mô hình đơn giản làm được như TCN.** Cây quyết định độ sâu 5, chỉ dùng giây cuối, đạt F1 [normal 1,0; syn 1,0; icmp 0,9991; udp 0,998], báo nhầm 2 cửa sổ Normal. Kết quả này **ngang TCN**.
  - Chỉ một đặc trưng `syn_out` hoặc `icmp_echo_out` đã cho AUC 1,0.
  - Luật tay "≥ 20 pps trong 3 giây" đạt SYN 0,9991 và ICMP 1,0, nhưng báo nhầm 24 cửa sổ.
- **Phép thử 6b chỉ chia số đếm**, còn các tỉ lệ (`syn_share`, `synack_per_syn`, `echo_share`…) và hình dạng theo thời gian giữ nguyên. Vì vậy recall 1,0 ở mức chia 32 (còn khoảng 2–6 pps) cho thấy mô hình dựa vào **tỉ lệ và mẫu hình**, không dựa vào khối lượng. Tuy nhiên phép thử này chưa mô phỏng tấn công chậm **trộn lẫn với traffic bình thường của thiết bị**. Khi trộn, các tỉ lệ sẽ bị pha loãng.
- **Lỗi ở cv3:**
  - 56 cửa sổ SYN của A6 rep2 bị đoán là Normal, 14 cửa sổ trên mỗi camera, rải rác trong đợt và trùng thời điểm giữa các camera. Đợt tấn công vẫn bị phát hiện với k = 3.
  - Đợt báo nhầm duy nhất đến từ 6 cửa sổ `CL3_powercycle` của androidbox_01 bị đoán là SYN: **thiết bị khởi động lại và mở kết nối hàng loạt**. Đây là loại hard negative cần thu thêm.
- **int8 chậm hơn float32 trên x86** vì 7 khối LayerNorm (MEAN, SQUARED_DIFFERENCE, RSQRT) và các phép QUANTIZE/DEQUANTIZE chèn giữa. Bản float32 thì dùng XNNPACK đã tối ưu. Cả hai đều dưới 1 ms cho mỗi thiết bị mỗi giây, nên tốc độ chưa phải vấn đề. Cần đo trên router thật.

**Kết luận lần chạy 1:** pipeline chạy đúng và int8 gần như không mất độ chính xác. Nhưng dữ liệu hiện tại **không phân biệt được TCN với một cây quyết định nông**, nên chưa chứng minh được giá trị của mô hình. Việc tiếp theo nằm ở dữ liệu và phép thử, không phải ở mô hình:
1. Thêm phép thử trộn tấn công chậm vào cửa sổ Normal của cùng thiết bị, rồi tính lại các tỉ lệ.
2. Đưa baseline cây và baseline luật vào notebook đánh giá.
3. Thu thêm hard negative (khởi động lại thiết bị, server cloud chết, cập nhật firmware) và tấn công nhiều mức tốc độ (R5).

## 8. Phụ lục: danh sách phiên DoS (đối chiếu với pcap và conntrack)

Thời gian là giờ UTC ngày 14/12. Tốc độ tính cho mỗi máy tấn công, đã khử bản sao.

| Phiên | Vector | Máy tấn công thật | Thời gian | Tốc độ | Trạng thái |
|---|---|---|---|---|---|
| A1_dos_udp_gateway_rep1_2026-12-07 | UDP | .14 | 01:36–01:56 | 50/giây (conntrack) | UDP qua conntrack |
| A2_dos_icmp_gateway_rep1_2026-12-07 | ICMP | .14 | 01:58–02:18 | 50/giây | Dùng được |
| A3_dos_syn_gateway_rep1_2026-12-07 | SYN | .14 | 02:19–02:39 | ≈103 gói/giây | Dùng được |
| A1_dos_udp_camera_rep2_2026-12-07 | UDP | camera_02 (.27) | 02:42–03:02 | 50/giây (conntrack) | UDP qua conntrack |
| A2_dos_icmp_camera_rep2_2026-12-07 | ICMP | camera_02 | 03:03–03:23 | 50/giây | Dùng được |
| A3_dos_syn_camera_rep2_2026-12-07 | SYN | camera_02 | 03:24–03:44 | ≈103 → ≈3,5 sau 4,5 phút | **Cắt** |
| A4_ddos_udp_rep1_2026-12-07 | UDP | camera_04 (.216), camera_02 | 03:47–04:07 | 50/giây mỗi máy (conntrack) | UDP qua conntrack |
| A4_ddos_udp_rep2_2026-12-07 | UDP | camera_04, .14 (INDEX ghi 5) | 04:14–04:34 | 50/giây mỗi máy (conntrack) | UDP qua conntrack; sửa INDEX |
| A5_ddos_icmp_rep1_2026-12-08 | ICMP | camera_02, camera_04 | 05:30–05:50 | 50/giây mỗi máy | Dùng được |
| A5_ddos_icmp_rep2_2026-12-08 | ICMP | 4 camera + .14 | 05:56–06:16 | 50/giây mỗi máy | Dùng được |
| A6_ddos_syn_rep1_2026-12-08 | SYN | camera_02, camera_04 | 06:17–06:37 | ≈103 gói/giây mỗi máy | Dùng được |
| A6_ddos_syn_rep2_2026-12-08 | SYN | 4 camera + .14 | 06:39–06:59 | ≈103 → ≈53 từ phút thứ 5 | Dùng được, có ghi chú |
| A8_stealth_camera_rep1_2026-12-08 | SYN | camera_02 | 07:02–07:22 | ≈43 gói/giây, đều đặn | Dùng được; sửa profile |
| A8_stealth_gateway_rep2_2026-12-08 | (SYN) | **không có** | 07:24–07:44 | 0 | **Bỏ** hoặc gán Normal |
| A1_dos_udp_camera_rep2_2026-12-14 | UDP | camera_02 | 07:46–08:06 | 100/giây (conntrack) | UDP qua conntrack |
| A1_dos_udp_gateway_rep1_2026-12-14 | UDP | .14 | 08:13–08:33 | 100/giây (conntrack) | UDP qua conntrack |
| A2_dos_icmp_gateway_rep1_2026-12-14 | ICMP | .14 | 08:47–09:07 | 100/giây | Dùng được |
| A3_dos_syn_gateway_rep1_2026-12-14 | SYN | .14 | 09:08–09:28 | ≈203 gói/giây | Dùng được |
| A2_dos_icmp_camera_rep1_2026-12-14 | ICMP | camera_04 | 09:30–09:40 | 100/giây | Dùng được |
| A3_dos_syn_camera_rep2_2026-12-14 | SYN | camera_04 | 09:47–09:57 | ≈200 gói/giây | Dùng được |
| A4_ddos_udp_rep1_2026-12-14 | UDP | camera_05 (.63), camera_04 | 10:07–10:17 | ≈97/giây mỗi máy (conntrack) | UDP qua conntrack |
| A4_ddos_udp_rep2_2026-12-14 | UDP | camera_04, 05, 06, .14 (INDEX ghi 5) | 10:18–10:28 | ≈100/giây mỗi máy (conntrack) | UDP qua conntrack; sửa INDEX |
| A5_ddos_icmp_rep1_2026-12-14 | ICMP | camera_04, camera_05 | 10:29–10:39 | 100/giây mỗi máy | Dùng được |
| A5_ddos_icmp_rep2_2026-12-14 | ICMP | 4 camera + .14 | 10:41–10:51 | 100/giây mỗi máy | Dùng được |

**Tổng phần dùng được (chưa tính bắt lại):**

- ICMP: 8 phiên, khoảng 130 phút;
- SYN: 7 phiên, khoảng 115 phút (A3_camera_12‑07 chỉ còn khoảng 4,5 phút);
- UDP: 8 phiên qua conntrack, nhưng hiện chỉ có giá trị trung bình cả phiên, chưa có chuỗi theo giây.
