# Tổng quan bài báo: các nhóm làm gì và xử lý dữ liệu ra sao

Ngày: 2026-12-15. Bối cảnh: bài toán của project là phát hiện thiết bị IoT trong nhà (camera, gateway) **đang flood ra một server bên ngoài**, xét theo từng thiết bị nguồn, chạy trên router OpenWrt. Pipeline hiện tại được mô tả ở mục 7 của [Danh_gia_Data_SmartHome.md](Danh_gia_Data_SmartHome.md).

Tài liệu gồm 4 phần:

1. Kết luận nhanh.
2. Các bài báo bên ngoài sát chủ đề nhất (8 bài).
3. Đánh giá 15 bài trong thư mục `Documents/`.
4. So sánh cách xử lý dữ liệu giữa các bài và pipeline của mình, kèm việc nên làm.

Ghi chú về nguồn: các bài trong `Documents/` được đọc từ bản PDF. Các bài bên ngoài được đọc toàn văn nếu tải được (Doshi 2018, IoTSTEED, Shortcut IoT 2026, Bad Smells 2024). Những bài chỉ đọc được tóm tắt có ghi rõ "(theo tóm tắt)".

---

## 1. Kết luận nhanh

1. **Rất ít bài làm đúng bài toán "thiết bị của mình đi tấn công người khác".** Phần lớn tài liệu phát hiện DDoS ở phía nạn nhân, trên các bộ CIC (CICIDS2017, CICDDoS2019). Bốn bài sát nhất là **Doshi 2018**, **N-BaIoT 2018**, **IoTSTEED 2020** và **D-WARD 2005**. Cả bốn đặt bộ phát hiện tại router nhà hoặc router nguồn và xét theo từng thiết bị.
2. **Gần như không ai có traffic tấn công thật trộn tự nhiên với traffic bình thường.**
   - Doshi tấn công từ một laptop Kali, sau đó **sửa IP, MAC và thời gian** để giả như camera tự tấn công.
   - IoTSTEED cũng **viết lại IP** trong capture tấn công rồi trộn vào trace bình thường.
   - Bài GRU-NTM thậm chí lấy normal và attack từ **hai dataset khác nhau**.

   Cách mình nội suy UDP (`ct_synthetic`, có nhiễu) cùng loại với các bài này. Điểm hơn là mình gắn cờ dữ liệu nội suy và không coi kết quả lớp UDP là kết quả thật.
3. **Điểm 99% thường đến từ "đường tắt", không phải từ việc mô hình học được hành vi tấn công.** Có 5 bằng chứng trực tiếp:
   - Arp 2022 dùng một baseline đơn giản dựa trên **tần suất gói**, đạt AUC 0,998 trên dữ liệu Mirai của Kitsune. Con số này cao hơn chính Kitsune (0,968).
   - Galala 2026 chỉ ra cách ghi giá trị rỗng (`0` hay `0.0`) trong Edge-IIoTset đủ để tách nhãn với accuracy 1,0000.
   - Bad Smells 2024 tách được attack và benign với 98% accuracy chỉ bằng TTL và Protocol trên UNSW-NB15.
   - Shortcut IoT 2026: dùng timestamp làm đặc trưng đẩy macro-F1 lên 99,28%. Chia ngẫu nhiên theo flow thổi phồng recall tới +14%.
   - Doshi 2018: đặc trưng quan trọng nhất là **kích thước gói** (Gini 0,51).

   Hiện tượng val F1 0,9999 ở lần train đầu của mình nằm đúng trong khuôn mẫu này.
4. **Những gì pipeline của mình đã làm đúng so với tài liệu:**
   - Chia theo phiên chứ không theo cửa sổ (đúng khuyến nghị của LUCID và Shortcut 2026).
   - Có LODO (đúng như Galala 2026).
   - Không dùng IP, MAC hay timestamp làm đặc trưng.
   - Đo cảnh báo giả theo giờ thay vì accuracy (đúng Arp P7, P8).
   - Tăng cường theo tốc độ: đây chính là "domain randomisation" mà Bad Smells 2024 khuyến nghị cho DoS.
   - Lượng tử hóa int8 có so sánh với float32.
5. **Những gì tài liệu làm mà mình chưa làm:**
   - Có **baseline ngưỡng đơn giản** để so sánh (Arp P6, Arp case study).
   - Kiểm tra **từng đặc trưng một** xem có đặc trưng nào một mình tách được lớp không (Galala, Engelen).
   - Có **tấn công thật** từ thiết bị bị nhiễm (N-BaIoT, Kitsune, CICIoT2023).
   - Báo cáo **trung bình ± độ lệch chuẩn qua nhiều seed** (Shortcut 2026).
   - Có thêm một nhánh **chỉ học từ normal** (autoencoder) để bắt tấn công chưa thấy bao giờ (Kitsune, N-BaIoT, LSTM-AE).

---

## 2. Bài báo bên ngoài sát chủ đề

### 2.1. Doshi, Apthorpe, Feamster (2018). *Machine Learning DDoS Detection for Consumer IoT Devices*. IEEE S&P Workshops

**Mức liên quan: rất cao.** Đây là bài gần nhất với bài toán của mình: router nhà phát hiện thiết bị IoT trong LAN đang phát DoS.

**Cách lấy dữ liệu:**
- Raspberry Pi 3 làm access point, đóng vai middlebox. Có 3 thiết bị: camera YI, công tắc WeMo, máy đo huyết áp.
- Normal: tự tương tác với thiết bị trong **10 phút**, gồm xem video HD và SD, bật tắt, cập nhật firmware. Lọc bỏ traffic không phải IoT.
- Attack: **không chạy Mirai thật** vì lý do an toàn. Dùng laptop Kali để chạy SYN flood và UDP flood (hping3) và HTTP GET flood (GoldenEye), mỗi loại khoảng 1,5 phút, nhắm vào Pi 2 chạy Apache.
- Ghép dữ liệu: *"combined the DoS traffic with the normal traffic, spoofing source IP addresses, MAC addresses, and packet send times"*. Mỗi thiết bị "thực hiện" mỗi loại tấn công một lần, thời lượng ngẫu nhiên 90–110 s. Tổng cộng 491.855 gói, trong đó 459.565 gói tấn công và **chỉ 32.290 gói normal**.

**Cách xử lý:**
- Tách gói theo IP nguồn (theo thiết bị), rồi chia thành **cửa sổ 10 s không chồng lấp**.
- Đặc trưng không trạng thái: kích thước gói, khoảng cách giữa các gói (ΔT) cùng đạo hàm bậc 1 và 2, one-hot giao thức.
- Đặc trưng có trạng thái: băng thông trong 10 s, số IP đích khác nhau, thay đổi số IP đích so với cửa sổ trước.

**Cách chia và kết quả:**
- **Chia ngẫu nhiên 85/15 theo gói.**
- KNN, DT, RF và NN đạt accuracy khoảng 0,999. Tác giả tự nhận baseline "đoán toàn attack" đã đạt 0,93.

**Điểm yếu về dữ liệu:**
- Dữ liệu cực nhỏ.
- Tấn công được ghép nhân tạo, nên kích thước gói và ΔT của attack đến từ laptop chứ không từ camera.
- Chia theo gói nên các gói cùng một đợt tấn công nằm cả ở train lẫn test.
- Không đo FP theo thời gian.

**Lấy gì cho project:**
- Bài này xác nhận hướng "tách theo thiết bị, rồi cửa sổ thời gian, rồi đặc trưng nhẹ" là đúng. Pipeline của mình tốt hơn ở cách chia dữ liệu và cách đo.
- Hai đặc trưng **số IP đích khác nhau** và **IP đích mới so với cửa sổ trước** đáng thêm vào. IoT thường chỉ nói chuyện với vài server cố định; bài IoTSTEED cũng dựa đúng vào điểm này.
- Hạn chế "attacker là laptop" giống hệt trường hợp của mình, nơi nạn nhân 10.20.0.2 là alias trên laptop_02.

### 2.2. Meidan et al. (2018). *N-BaIoT: Network-based Detection of IoT Botnet Attacks Using Deep Autoencoders*. IEEE Pervasive Computing (theo tóm tắt)

**Mức liên quan: cao.**
- **9 thiết bị IoT thương mại bị nhiễm thật** Mirai và BASHLITE. Tấn công phát ra từ chính thiết bị, gồm UDP flood, SYN flood, ACK flood và scan.
- Trích đặc trưng thống kê kiểu Kitsune (cửa sổ suy giảm theo thời gian).
- Mỗi thiết bị có **một autoencoder riêng, chỉ train trên traffic bình thường** của thiết bị đó. Gói nào tái tạo kém thì coi là bất thường. Báo cáo TPR 100%.
- Bị phê bình là một mô hình cho mỗi thiết bị khó mở rộng. Ngoài ra dataset cho thấy normal và attack được ghi ở các phiên tách rời, cùng loại rủi ro "chronological artifact" mà Shortcut 2026 mô tả.

**Lấy gì:** cách train một mô hình bình thường cho từng **nhóm** thiết bị (camera, gateway), đặt song song với mô hình phân lớp. Nhánh này có thể bắt các tấn công không nằm trong 3 lớp SYN, ICMP, UDP.

### 2.3. Guo & Heidemann (2020). *IoTSTEED: Bot-side Defense to IoT-based DDoS Attacks*. USC/ISI TR-738

**Mức liên quan: rất cao,** vì bài này **chạy thật trên OpenWrt** (Linksys WRT1900ACS, OpenWrt 19.07.1).

**Cách làm:**
- Dựa trên luật, không dùng ML.
- Nhận diện thiết bị IoT trong nhà, học danh sách server lành tính mà từng thiết bị hay gọi tới, rồi chặn traffic tới server lạ.

**Dữ liệu:**
- Normal: phát lại **10 ngày** traffic lành tính của một mạng truy cập có 14 thiết bị IoT và 6 thiết bị không phải IoT.
- Attack: lấy capture tấn công thật, **viết lại IP nạn nhân** (ví dụ thay IP B-root bằng IP Krebs) và **chèn DNS giả** ở đầu, rồi trộn vào trace bình thường.

**Kết quả:**
- Nhận đúng 20/20 thiết bị.
- Đánh dấu nhầm 2% server lành tính là đáng ngờ; làm rơi 0,45% gói lành tính.
- Chạy thật 10 ngày trên router, dùng khoảng 4% của 512 MB RAM.

**Bài học về dữ liệu:**
- Có thiết bị (Foscam) liên tục gọi server mới qua **UPnP**, gây cả FP lẫn FN. Kết quả khác nhau giữa phát lại trace và chạy thật trên router vì UPnP bật hay tắt.
- Nói cách khác, **cấu hình router làm thay đổi phân bố dữ liệu**. Đây là cùng loại vấn đề với PPE offload ở project mình.

**Lấy gì:**
- Đánh giá trên **nhiều ngày normal liên tục** để đo FP mỗi giờ. Mình nên có thêm vài ngày normal thuần, không có tấn công.
- Ghi lại cấu hình router (offload, UPnP) như một phần của dataset.

### 2.4. Mirkovic & Reiher (2005). *D-WARD: A Source-End Defense Against Flooding DoS*. IEEE TDSC (theo tóm tắt)

- D-WARD đặt tại router mạng nguồn và theo dõi **cả hai chiều**. Mỗi peer có thống kê nhẹ, so với mô hình bình thường, nếu lệch thì **giới hạn tốc độ** luồng ra.
- Mô hình TCP dựa trên **tỉ lệ gói gửi đi so với gói nhận về**: flood thì gửi nhiều mà không có phản hồi.
- Ý này chính là đặc trưng "unreplied" trong nhánh conntrack của mình. Bài này là cơ sở lý thuyết tốt để trích dẫn cho nhánh B.

### 2.5. Neto et al. (2023). *CICIoT2023*. Sensors 23(13) 5941 (theo tóm tắt)

- 105 thiết bị, 33 loại tấn công thuộc 7 nhóm. **Phần lớn tấn công do chính thiết bị IoT phát ra.** Tác giả nêu rằng các dataset trước dùng máy tính làm attacker.
- Bài CNN-LSTM 2024 trong `Documents/` dùng dataset này.
- **Lấy gì:** đây là nguồn ngoài có traffic "thiết bị IoT là nguồn tấn công", có thể dùng để kiểm tra chéo nhánh pcap. Cần lưu ý dataset này cũng là testbed CIC, nên mang các rủi ro mà Engelen và Bad Smells đã chỉ ra.

### 2.6. Roy & Minu (2026). *Unmasking Shortcut Learning in IoT Intrusion Detection*. arXiv 2609.28725, đang bình duyệt

**Dataset:** CyberFlowIoT-GICAP, 3,6 triệu flow trong 126 file PCAP.

**Ba cơ chế đường tắt:**
1. Định danh host (IP, MAC, OUI cố định của testbed).
2. Dấu thời gian ghi (attack và normal được ghi ở các khoảng thời gian khác nhau).
3. Rò rỉ trong phiên (các flow cùng phiên nằm ở cả train và test).

**Kết quả chính:**
- Chỉ dùng đặc trưng hành vi: LightGBM, RF và MLP đều đạt khoảng **92,6%** macro-F1. Trần hiệu năng do đặc trưng quyết định, không do mô hình.
- Thêm timestamp: lên **99,28%**.
- Chia ngẫu nhiên theo flow: recall tăng **+14%** so với chia theo PCAP.
- Tấn công tốc độ cao vẫn giữ recall trên 99,8% chỉ bằng hành vi. DNS beaconing (tốc độ thấp) tụt về **0%** khi bỏ đặc trưng định danh.

**Checklist 4 điểm:**
1. Chia theo file capture hoặc theo thiết bị.
2. Bỏ IP, MAC, OUI và timestamp tuyệt đối khỏi đặc trưng.
3. Báo cáo **mean ± std qua nhiều seed** và thử cả mô hình cây lẫn mạng nơ-ron.
4. Báo cáo recall cho từng loại tấn công.

**Đối chiếu với mình:** điểm 1, 2 và 4 đã có. Điểm 3 chưa có; nên chạy 3–5 seed và thêm một mô hình cây (LightGBM hoặc RF) trên cùng đặc trưng làm baseline.

### 2.7. Flood, Engelen, Aspinall, Desmet (2024). *Bad Design Smells in Benchmark NIDS Datasets*. IEEE EuroS&P

Bài phân tích thủ công 7 dataset benchmark và tìm ra 6 "mùi" thiết kế:
- dữ liệu kém đa dạng;
- đặc trưng phụ thuộc lẫn nhau cao;
- ground truth không rõ ràng;
- traffic collapse;
- đa dạng giả tạo;
- nhãn sai.

**Hai ví dụ cụ thể:**
- Trên UNSW-NB15, chỉ Protocol và TTL đã tách attack và benign với **98%** accuracy.
- Một bộ phát hiện concept drift có vẻ tốt (CADE) thực ra dựa vào lỗi của dataset.

**Khuyến nghị quan trọng nhất cho DoS:**
- Lớp DoS Hulk trong CICIDS2017 chỉ được tạo ở một điều kiện mạng và một trang web cố định.
- Tác giả sinh lại DoS với **băng thông attacker ngẫu nhiên 1–50 Mbps** và kích thước trang 1–10 MB, tổng 60 tổ hợp. Họ gọi cách này là **domain randomisation**.
- Không nên train và test trên cùng một lớp tấn công từ cùng một dataset rồi gọi đó là "tổng quát hóa".

**Đối chiếu:** tăng cường theo tốc độ (chia số đếm cho k ∈ [1, 16]) và nhiễu flood của mình đi đúng hướng này. Bước tiếp theo là cho **thời lượng tấn công, kích thước gói và số đích** cũng ngẫu nhiên khi thu lại dữ liệu.

### 2.8. TCN lượng tử hóa int8 trên thiết bị biên (theo tóm tắt)

- Một bài Healthcare-IoT (arXiv 2608.00118) chuyển **TCN sang TFLite full-integer int8** và chạy trên Raspberry Pi 4. Kết quả: accuracy DDoS gần như không đổi so với FP32, file nhỏ khoảng 4 lần.
- Bài trên Cortex-M4 (arXiv 2511.03201) báo int8 đạt 99,10% và nhanh hơn 12 lần.
- Không tìm thấy bài nào chạy mô hình nơ-ron trên **OpenWrt**. Bài thực tế nhất trên OpenWrt là IoTSTEED, và bài này dùng luật.

**Đối chiếu:** lựa chọn TCN + int8 của mình khớp với hướng này. Đo độ trễ và RAM **trên chính router** sẽ là đóng góp mà tài liệu đang thiếu.

---

## 3. Đánh giá 15 bài trong `Documents/`

Thang điểm: **Liên quan** là mức sát với bài toán "IoT flood ra ngoài, theo thiết bị, trên router". **Tin cậy** là mức tin vào con số họ báo cáo, xét theo cách xử lý dữ liệu.

### 3.1. Bảng tổng hợp

| Bài | Dữ liệu | Xử lý dữ liệu chính | Cách chia | Vấn đề | Liên quan | Tin cậy |
|---|---|---|---|---|---|---|
| **Kitsune** 2018 | Camera IP thật + mạng IoT Wi-Fi 9 thiết bị, có Mirai thật | Thống kê gia tăng có suy giảm theo nhiều cửa sổ thời gian; 115 đặc trưng/gói | Train trên **1 triệu gói đầu** (chỉ normal), chạy trên phần còn lại | Arp 2022 chỉ ra dữ liệu Mirai có thể tách bằng tần suất gói (baseline đơn giản AUC 0,998 > 0,968) | Cao | Trung bình |
| **LUCID** 2020 | ISCX2012, CIC2017, CSE-CIC2018 (pcap) | Cửa sổ t giây, nhóm theo 5-tuple, tối đa n gói/mẫu; **bỏ IP và port**; chuẩn hóa [0,1]; đệm 0 | **Chia theo flow** để tránh "nhiễm"; cân bằng 1:1; trộn 3 năm | Tự nhận CNN có thể học từ "Highest Layer"; train trên ISCX, test CIC2017 thì FNR khoảng 17% | Cao | Khá |
| **Arp** 2022 (Dos & Don'ts) | 30 bài báo top-tier | 10 lỗi phổ biến: sampling bias, nhãn sai, data snooping, spurious correlation, baseline kém, đo sai, base rate, chỉ đánh giá trong lab… | – | – | Rất cao (phương pháp) | Cao |
| **Engelen** 2021 | CICIDS2017 | Tìm lỗi CICFlowMeter: flow kết thúc ở FIN đầu tiên tạo "TCP appendix"; nhãn chỉ theo IP + khung giờ; DoS Hulk cài sai; hơn 25% flow là rác | Sinh lại flow, thêm nhãn "Attempted", lọc flow không có payload | – | Cao (phương pháp) | Cao |
| **Galala** 2026 | Edge-IIoTset → xây lại AgriEdge | Phát hiện `0` và `0.0` mã hóa nguồn file nên 4 cột tách nhãn với acc 1,0000; dựng lại từ PCAP thô với parse thống nhất | 5-fold × 3; **leave-one-device-out** | Sau sửa lỗi, mô hình tốt nhất còn 0,95; LODO giữa lớp cảm biến và chấp hành tụt về **0,51** | Cao | Cao |
| **Edge-IIoTset** 2022 | Testbed IIoT, 14 tấn công | Xóa trùng, NaN, INF; bỏ IP, port, timestamp, payload; one-hot; StandardScaler; **SMOTE** | train_test_split ngẫu nhiên | Chính công thức one-hot của họ gây rò rỉ (Galala 2026) | Trung bình | Thấp |
| **Autoencoder IIoT** 2025 | Edge-IIoTset | Bỏ cột tương quan > 0,6; MinMax; autoencoder có trọng số lớp để giảm chiều; Decision Tree; chạy trên Jetson Nano | Ngẫu nhiên | F1 99,94% trên dataset có rò rỉ, nên con số không đáng tin | Thấp | Thấp |
| **LSTM-AE** 2023 | CICDDoS2019 (DNS, LDAP, SNMP reflection) | Train **chỉ trên benign**; ngưỡng theo lỗi tái tạo; chuỗi flow theo thời gian | 70/10/20 | Phản xạ khuếch đại khác bài toán outbound của mình; không rõ chuỗi được cắt theo phiên hay không | Trung bình | Trung bình |
| **Ramzan** 2023 | CICDDoS2019, CICIDS2017 | Xóa dòng thiếu; StandardScaler; label encode; chọn 20 đặc trưng bằng Extra Trees | **Ngẫu nhiên 70/30** | Chuẩn hóa và chọn đặc trưng trước khi chia (data snooping, Arp P3); chỉ báo accuracy | Thấp | Thấp |
| **CNN-LSTM** 2024 | CICIoT2023 (+ thử CICIDS2017) | "Chuỗi" là 45 đặc trưng của **một dòng**, không phải chuỗi thời gian; nhãn nhị phân | 80/20 rồi tách test | FPR 9,17% mà vẫn gọi là "chấp nhận được"; với base rate thực tế thì quá cao | Trung bình (dataset) | Thấp |
| **GRU-NTM** 2025 | **Normal lấy từ UNSW-NB15, attack lấy từ Bot-IoT** | Chia khúc 80.000 mẫu, **xáo trộn rồi mới cắt cửa sổ 10 bước**; MinMax; giữ IP, port, timestamp | 20% validation | Ba lỗi nghiêm trọng: nhãn trùng với nguồn dataset; cửa sổ sau khi xáo không còn là chuỗi thời gian; đặc trưng định danh | Thấp | Rất thấp |
| **DDoSDet** 2022 | CICDDoS2019 | Cân bằng theo loại tấn công | Test có **loại tấn công không có trong train** (điểm tốt) | Thiếu chi tiết; chỉ báo accuracy 99,7% | Thấp | Thấp |
| **MLP-GRU LEO** 2023 | Mô phỏng OMNeT++ | Trích sự kiện từ log mô phỏng | – | Bài học hay: giám sát toàn mạng thì trên 99,33%; quan sát **một phần** thì 96,12% và FPR 3,72% | Thấp (miền khác) | Trung bình |
| **Survey AI DDoS** 2025 | Tổng hợp | Phân loại DDoS; dataset; tăng cường (SMOTE, ADASYN, GAN) | – | Dùng làm tài liệu tra cứu | Trung bình | – |
| **Chung** 2014 | Nhạc, giọng nói | So sánh GRU và LSTM | – | Không liên quan tới dữ liệu mạng | Thấp | Cao (trong phạm vi bài) |

### 3.2. Nhận xét theo nhóm thư mục

**`01_Datasets/`.** Đây là nhóm giá trị nhất về phương pháp:
- Engelen và Galala dạy cách **kiểm tra dataset trước khi tin con số**: đọc lại pcap, thử từng đặc trưng đơn lẻ, xây lại từ dữ liệu thô.
- Edge-IIoTset chủ yếu đóng vai "ví dụ cảnh báo".

**`02_LSTM_GRU_DDoS/`.** Nhóm yếu nhất. Cả 5 bài DDoS đều:
1. dùng dataset CIC hoặc Bot-IoT;
2. chia ngẫu nhiên theo dòng;
3. báo accuracy khoảng 99%;
4. không đo FP theo thời gian;
5. không làm bài toán outbound theo thiết bị.

Bài GRU-NTM có lỗi nghiêm trọng nhất (normal và attack từ hai dataset khác nhau, xáo trước khi cắt cửa sổ). Nếu cần trích dẫn cho phần "chọn kiến trúc mạng hồi quy hay tích chập", Chung 2014 đủ cho GRU so với LSTM. Nhưng TCN của mình không cần các bài này để biện minh.

**`03_Baselines_Methodology/`.** Kitsune, LUCID và Arp là ba bài nên đọc kỹ nhất:
- **Kitsune** cho thấy cách trích đặc trưng online và nhẹ trên router.
- **LUCID** cho thấy cách cắt cửa sổ và cách chia chống rò rỉ, và đã chạy trên thiết bị biên.
- **Arp** là khung để tự kiểm tra cả project.

DDoSDet và Autoencoder IIoT có thể bỏ qua.

**Các bài còn thiếu trong thư mục, nên bổ sung:**
- Doshi 2018
- IoTSTEED 2020
- N-BaIoT 2018
- D-WARD 2005
- Bad Smells 2024
- Shortcut IoT 2026

---

## 4. So sánh cách xử lý dữ liệu và việc nên làm

### 4.1. Bảng đối chiếu

| Vấn đề dữ liệu | Tài liệu xử lý thế nào | Pipeline của mình | Đánh giá |
|---|---|---|---|
| Không có traffic tấn công thật từ thiết bị | Doshi và IoTSTEED: lấy capture tấn công từ máy khác, sửa IP, MAC, thời gian rồi trộn vào. N-BaIoT, Kitsune: nhiễm Mirai thật | SYN và ICMP thật nhưng attacker là laptop (alias); UDP được nội suy, gắn cờ `ct_synthetic`, có nhiễu drop và stall→burst | Ngang mức tài liệu, minh bạch hơn. Muốn vượt thì cần tấn công phát từ chính camera hoặc gateway (yêu cầu R1–R7) |
| Đặc trưng định danh (IP, MAC, port, timestamp) | LUCID, Edge-IIoTset bỏ; Shortcut 2026 bắt buộc bỏ | Không dùng; đặc trưng là số đếm và tỉ lệ theo thiết bị | Đúng |
| Rò rỉ giữa train và test | LUCID chia theo flow; Shortcut 2026 theo PCAP; Galala dùng LODO | Fold theo **phiên**, xếp kiểu rắn theo lớp; thêm LODO 5 nhóm | Đúng, chặt hơn phần lớn tài liệu |
| Đường tắt theo khối lượng hoặc tốc độ | Arp: baseline tần suất gói thắng Kitsune. Bad Smells: ngẫu nhiên hóa băng thông 1–50 Mbps | Tăng cường chia tốc độ k ∈ [1, 16], sàn 5 pps; stress test rate scaling 1–32× | Đúng hướng. **Thiếu baseline ngưỡng** để chứng minh mô hình hơn luật đơn giản |
| Kiểm tra đặc trưng đơn lẻ | Galala: thử từng cột; Engelen: kiểm tra độ quan trọng đặc trưng | Có bảng AUC từng đặc trưng, gồm độ trơn (1,000 → 0,953) | Đã có; nên đưa luôn vào notebook đánh giá |
| Mất cân bằng lớp | SMOTE (Edge-IIoTset, survey); cân bằng 1:1 (LUCID); trọng số lớp (Autoencoder IIoT) | Trọng số lớp `(n0/n)^0.5`; không sinh mẫu SMOTE | Hợp lý. Với chuỗi thời gian, SMOTE nội suy giữa hai cửa sổ không có ý nghĩa vật lý |
| Chuẩn hóa | MinMax hoặc StandardScaler, nhiều bài fit trên toàn bộ dữ liệu trước khi chia (Ramzan) | log1p + `Normalization` lấy μ, σ **từ tập train của từng split**, đặt trong mô hình | Đúng, không snooping |
| Cửa sổ thời gian | Doshi: 10 s không chồng lấp theo thiết bị. LUCID: t giây theo flow. Kitsune: suy giảm 100 ms–1 phút. GRU-NTM: cắt sau khi xáo (sai) | 10 × 1 s (pcap) + 30 × 1 s (conntrack), theo thiết bị, nhân quả | Đúng. Có thể cân nhắc thêm đặc trưng nhiều thang thời gian kiểu Kitsune |
| Điểm quan sát bị khuất | LEO: quan sát một phần làm F1 tụt khoảng 3%. IoTSTEED: UPnP thay đổi kết quả. Kitsune: có tấn công không đi qua router | PPE offload làm UDP biến mất khỏi pcap, nên thêm nhánh conntrack | Đúng là vấn đề thật. Cần ghi cấu hình router (offload, UPnP) cho mỗi lần thu |
| Thước đo | Đa số chỉ báo accuracy. Kitsune: TPR tại FPR = 0. Arp P7, P8: chú ý base rate | FP episode/giờ/thiết bị, độ trễ phát hiện, quy tắc k giây liên tiếp | Tốt hơn hẳn tài liệu |
| Độ ổn định | Shortcut 2026: mean ± std qua nhiều seed | 1 seed (SEED = 42) | **Chưa có** |
| Tấn công chưa thấy bao giờ | DDoSDet test trên loại tấn công không có trong train; N-BaIoT, Kitsune, LSTM-AE học chỉ từ normal | Phân lớp 4 lớp đóng | **Chưa có** |
| Thiết bị biên | LUCID: Jetson TX2. Autoencoder IIoT: Jetson Nano. IoTSTEED: OpenWrt, 4% của 512 MB. TCN int8: Pi 4 | int8 TFLite, đo độ trễ trên CPU máy chủ | Cần đo trên router thật |

### 4.2. Việc nên làm, xếp theo mức ưu tiên

1. **Thêm baseline ngưỡng vào notebook đánh giá.** Bài học từ Arp 2022 và Doshi 2018. Ví dụ: cảnh báo khi `pkts_out` ≥ X pps trong k giây, hoặc khi tỉ lệ unreplied ≥ Y. Nếu TCN không hơn rõ ở FP/giờ và ở phép thử tốc độ thấp (chia 8–32 lần), thì "mô hình học sâu" chưa được biện minh. Đây là câu hỏi người phản biện chắc chắn sẽ hỏi.
2. **Chạy 3–5 seed** cho holdout và CV, rồi báo mean ± std. Thêm một mô hình cây (LightGBM hoặc RF) trên đặc trưng làm phẳng của cùng cửa sổ. Bài học từ Shortcut 2026: nếu cây và TCN ngang nhau thì trần hiệu năng nằm ở đặc trưng.
3. **Thêm hai đặc trưng về đích:** số IP đích khác nhau trong cửa sổ, và tỉ lệ đích mới so với lịch sử thiết bị. Bài học từ Doshi và IoTSTEED. Flood tới một server lạ là tín hiệu mạnh và **không phụ thuộc tốc độ**, nên giúp bắt các đợt tấn công tốc độ thấp.
4. **Thu vài ngày normal liên tục, không có tấn công** để đo FP/giờ sát thực tế, như IoTSTEED dùng 10 ngày. Ghi lại cấu hình router (PPE offload, UPnP) cho mỗi lần thu.
5. **Thêm nhánh chỉ học từ normal** (autoencoder theo nhóm thiết bị), chạy song song với bộ phân lớp. Bài học từ N-BaIoT, Kitsune, LSTM-AE. Nhánh này bắt được tấn công ngoài 3 lớp đã biết và giúp kiểm tra phần "tấn công chưa thấy bao giờ".
6. **Khi thu lại dữ liệu (R1–R7):** tấn công phải phát ra từ chính thiết bị (dựng một client nhẹ trên gateway, hoặc dùng camera có shell). Ngẫu nhiên hóa tốc độ, thời lượng, kích thước gói và đích. Đây là domain randomisation theo Bad Smells.
7. **Đo int8 trên router thật:** độ trễ, RAM, CPU khi đang forward traffic. Theo những gì tìm được, chưa có bài nào làm điều này cho mô hình nơ-ron trên OpenWrt.

---

## 5. Nguồn

**Bài trong `Documents/`:**
- `01_Datasets/`: Engelen 2021, Ferrag 2022 (Edge-IIoTset), Galala 2026.
- `02_LSTM_GRU_DDoS/`: Chung 2014, Wei 2023 (LSTM-AE), Sitouah 2023 (LEO), Ramzan 2023, Gueriani 2024 (CNN-LSTM), Panggabean 2025 (GRU-NTM).
- `03_Baselines_Methodology/`: Mirsky 2018 (Kitsune), Doriguzzi-Corin 2020 (LUCID), Rangapur 2022 (DDoSDet), Arp 2022, Hasan 2025 (Autoencoder IIoT), Apostu 2025 (Survey).

**Bài bên ngoài:**
- [Doshi, Apthorpe, Feamster 2018: ML DDoS Detection for Consumer IoT Devices (arXiv 1804.04159)](https://arxiv.org/pdf/1804.04159)
- [Meidan et al. 2018: N-BaIoT (arXiv 1805.03409)](https://arxiv.org/pdf/1805.03409) · [Dataset UCI](https://archive.ics.uci.edu/dataset/442)
- [Guo & Heidemann 2020: IoTSTEED (ISI-TR-738)](https://ant.isi.edu/~johnh/PAPERS/Guo20b.pdf)
- [Mirkovic & Reiher 2005: D-WARD (IEEE TDSC)](https://www.isi.edu/people-mirkovic/wp-content/uploads/sites/52/2023/10/tdsc.pdf)
- [Neto et al. 2023: CICIoT2023 (Sensors)](https://www.ncbi.nlm.nih.gov/pmc/articles/PMC10346235/) · [Trang dataset](https://www.unb.ca/cic/datasets/iotdataset-2023.html)
- [Roy & Minu 2026: Unmasking Shortcut Learning in IoT Intrusion Detection (arXiv 2609.28725)](https://arxiv.org/pdf/2609.28725)
- [Flood et al. 2024: Bad Design Smells in Benchmark NIDS Datasets (EuroS&P)](https://detlearsom.github.io/pubs/BadSmells-EuroSP24-finaldraft.pdf)
- [Deep Learning for Cyber Threat Detection in Healthcare-IoT, TCN int8 (arXiv 2608.00118)](https://arxiv.org/pdf/2608.00118)
- [Int8 IDS trên Cortex-M4 (arXiv 2511.03201)](https://arxiv.org/pdf/2511.03201v1)
- [Mergendahl 2018: source-end defense, FR-WARD (U. Oregon)](https://www.cs.uoregon.edu/Reports/DRP-201805-Mergendahl.pdf)
