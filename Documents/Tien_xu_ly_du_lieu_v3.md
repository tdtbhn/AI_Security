# Tiền xử lý dữ liệu Data_SmartHome (v3)

> Ngày viết: 23/12/2026. Số liệu lấy từ lần chạy notebook ngày 22/12/2026.
> Cập nhật 24/12/2026: thêm cách tăng cường mới (bước 9, bước 10, mục 7, mục 8). Mô hình mới chưa được train, nên chưa có kết quả.
> Cập nhật 24/12/2026: loại laptop thu dữ liệu (`laptop_03`, IP 192.168.1.78) khỏi mọi tập train, val, test (mục 2.2). Số ở mục 2.2–2.4 đã tính lại; các hình vẽ vẫn là của lần chạy trước, còn máy này.
> Mã nguồn: [data_processing.ipynb](../Code/NoteBook/data_processing.ipynb) (làm sạch, gán nhãn) và `feature_extraction.ipynb` (đặc trưng, cửa sổ, chia tập).
> Cập nhật 28/12/2026: từ bản v4, `feature_extraction.ipynb` đã gộp vào `data_processing.ipynb`, và dữ liệu nằm ở `smarthome_v4`. Tài liệu này vẫn mô tả bản v3; notebook v3 xem ở commit `3fb0c1e`.

## 1. Tóm tắt

**Bài toán:** nhận ra thiết bị IoT trong nhà (camera, gateway) đang đi tấn công, xét riêng từng thiết bị nguồn, mỗi giây một lần.

**Tiền xử lý biến** 126 phiên thu mạng (khoảng 50 giờ, 16,4 triệu gói IPv4) **thành** 1.415.014 cửa sổ thời gian. Mỗi cửa sổ là một mẫu của mô hình, gồm hai bảng số và một nhãn:

| | Nhánh A | Nhánh B |
|---|---|---|
| Nguồn | gói tin bắt trên router (`capture.pcap`) | bảng conntrack của router, chụp mỗi giây |
| Kích thước | 10 giây × 20 đặc trưng | 30 giây × 7 đặc trưng |
| Bước trượt | 1 giây | 1 giây |
| Dùng để thấy | SYN flood, ICMP flood, quét mạng | UDP flood |

Nhãn gồm 5 lớp: `normal`, `syn`, `icmp`, `udp`, `scan`.

```
capture.pcap ───────────► tshark ──► làm sạch gói ─┐
                                                   ├─► đếm theo (thiết bị, giây) ─► gán nhãn
conntrack_snapshots.txt ► hiệu số hai bản chụp ────┘                │
                                                                   ▼
          chia tập ◄── giảm mẫu nhàn rỗi ◄── cắt cửa sổ ◄── 27 đặc trưng mỗi giây
```

**Thuật ngữ**

- **conntrack:** bảng của Linux trên router, ghi từng luồng đang mở cùng số gói đi và về. Luồng chưa có gói trả lời mang cờ `[UNREPLIED]`.
- **offload:** router chuyển luồng cho phần cứng xử lý, CPU không thấy gói nữa nên pcap cũng không có. conntrack vẫn đếm được.
- **flood:** gửi dồn dập gói tới một server để làm nó quá tải. **scan** (quét mạng): thử lần lượt nhiều cổng hoặc nhiều IP để tìm chỗ hở.

## 2. Dữ liệu phân bổ như thế nào

### 2.1. Nguồn thu

| Tập gốc | Phiên gốc | Phiên dùng | Nội dung |
|---|---|---|---|
| `dataset_normal` | 32 | 32 | Sinh hoạt bình thường: yên tĩnh, làm việc, giải trí, giờ cao điểm, thiết bị ra vào mạng |
| `dataset_dos` | 24 | 16 | SYN, ICMP flood thu ngày 14/12 |
| `dataset_dos_new` | 12 | 12 | SYN, ICMP, UDP flood thu ngày 21/12, có conntrack mỗi giây |
| `dataset_recon` | 68 | 66 | Quét ping, quét cổng SYN / connect / UDP, dò mật khẩu telnet |
| **Tổng** | **136** | **126** | |

Mười phiên bị bỏ: 8 phiên UDP flood cũ (flood không có trong pcap, conntrack chỉ được chụp ở đầu và cuối phiên) và 2 phiên quét có file ghi hỏng.

### 2.2. Hai nhóm dữ liệu

UDP flood chỉ đo được khi có conntrack mỗi giây, nên cửa sổ được tách thành hai nhóm:

- **`main`:** dùng để train, chọn mô hình và kiểm tra. Gồm 30 phiên có conntrack mỗi giây, máy quét trong 3 phiên quét ping, và camera trong 3 phiên có cảnh điện thoại xem camera qua mạng nội bộ.
- **`old`:** phần còn lại, thu vào những ngày khác. **Không bao giờ dùng để train**, chỉ để kiểm tra.

**Laptop thu dữ liệu không nằm trong nhóm nào.** `laptop_03` (IP 192.168.1.78) SSH vào router để bắt gói, nên không phải thiết bị bình thường trong nhà. Máy này chỉ có nhãn `normal`: loại nó bỏ đi 25.283 cửa sổ `main` và 78.197 cửa sổ `old`, không mất cửa sổ tấn công nào. Các cửa sổ này vẫn còn trong `windows.npz`, nhưng không có trong tập nào của `splits.npz`. Danh sách máy bị loại là `EXCLUDE` ở ô đầu của `feature_extraction.ipynb`.

| Lớp | `main` (cửa sổ) | Tỉ lệ | `old` (cửa sổ) | Tỉ lệ |
|---|---:|---:|---:|---:|
| normal | 290.189 | 84,7% | 888.291 | 91,7% |
| syn | 9.413 | 2,7% | 12.439 | 1,3% |
| icmp | 9.518 | 2,8% | 16.140 | 1,7% |
| udp | 9.485 | 2,8% | 0 | 0% |
| scan | 24.016 | 7,0% | 52.043 | 5,4% |
| **Tổng** | **342.621** | | **968.913** | |

Dữ liệu lệch mạnh về `normal`, giống thực tế. Khi train, mỗi lớp có trọng số `√(số normal / số của lớp)`: khoảng 4,4 cho mỗi loại flood và 3,1 cho `scan`. Không cân bằng hoàn toàn, vì làm vậy mô hình sẽ báo nhầm nhiều.

![Số giờ dữ liệu theo nhãn và loại thiết bị](hinh_tien_xu_ly/1_phan_bo_nhan.png)

### 2.3. Phân bổ theo thiết bị (nhóm `main`)

| Thiết bị | normal | syn | icmp | udp | scan |
|---|---:|---:|---:|---:|---:|
| camera_02 | 31.139 | 2.097 | 2.074 | 3.143 | 5.974 |
| camera_04 | 26.508 | 3.158 | 2.125 | 2.118 | 13.813 |
| camera_05 | 43.977 | 1.017 | 2.124 | 1.053 | 0 |
| camera_06 | 45.041 | 1.041 | 1.062 | 1.053 | 0 |
| gateway | 27.141 | 2.100 | 2.133 | 2.118 | 4.229 |
| laptop, điện thoại, Android box, thiết bị lạ | 116.383 | 0 | 0 | 0 | 0 |

Chỉ camera và gateway đi tấn công, đúng với mục tiêu bài toán. Vì vậy loại thiết bị **không** được đưa vào mô hình: nếu có, mô hình chỉ cần học "laptop thì luôn bình thường".

### 2.4. Chia train / val / test

| Tập | Đơn vị | normal | syn | icmp | udp | scan | Tổng |
|---|---:|---:|---:|---:|---:|---:|---:|
| train | 18 | 141.766 | 7.289 | 7.435 | 7.395 | 14.672 | 178.557 |
| val | 10 | 71.986 | 1.062 | 1.012 | 1.065 | 5.533 | 80.658 |
| test | 11 | 76.437 | 1.062 | 1.071 | 1.025 | 3.811 | 83.406 |

**Đơn vị chia là cả phiên, không phải từng cửa sổ.** Hai cửa sổ liền nhau trùng nhau 9/10 nội dung ở nhánh A. Nếu trộn ngẫu nhiên, tập test chứa gần như bản sao của tập train và kết quả sẽ đẹp giả. Riêng nhóm Normal có conntrack chỉ có một phiên, nên phiên đó được cắt thành 4 khối thời gian liền nhau.

Ngoài cách chia trên còn có:

- **Kiểm định chéo 4 phần** (`cv0`–`cv3`): mỗi phần lần lượt làm tập test.
- **Để riêng từng thiết bị** (`lodo_*`): train không có thiết bị đó, rồi test trên chính nó, để biết mô hình có nhận ra thiết bị chưa từng thấy không.

## 3. Thư viện và công cụ

Môi trường: Python 3.10.12.

| Công cụ | Phiên bản | Dùng để |
|---|---|---|
| `tshark` | 3.6.2 | Đọc pcap, xuất các trường của từng gói |
| `pandas` | 2.3.3 | Lọc gói, gom nhóm theo (thiết bị, giây), ghép bảng |
| `numpy` | 1.26.4 | Tính đặc trưng, cắt cửa sổ (`sliding_window_view`), lưu `.npz` |
| `pyarrow` | 25.0.1 | Đọc, ghi file `.parquet` |
| `scikit-learn` | 1.7.2 | Tính AUC của từng đặc trưng |
| `matplotlib` | 3.10.8 | Vẽ hình |
| `tensorflow` / `keras` | 2.20.0 / 3.12.0 | Chuẩn hóa (lớp `Normalization` nằm trong mô hình) và train |

Mọi hàm tự viết đều nằm ngay trong notebook, không có file `.py` riêng:

| Notebook | Hàm chính |
|---|---|
| [data_processing.ipynb](../Code/NoteBook/data_processing.ipynb) | `read_conntrack` (7 bộ đếm conntrack), `lan_counters` (3 bộ đếm quét mạng) |
| `feature_extraction.ipynb` | `make_features`, `make_lan_features` (20 đặc trưng nhánh A), `make_ct_features` (7 đặc trưng nhánh B) |
| [train_model.ipynb](../Code/NoteBook/train_model.ipynb) | `augment`, `diversify` (tăng cường dữ liệu) |
| [evaluate_model.ipynb](../Code/NoteBook/evaluate_model.ipynb) | Bản chép của các phép biến đổi, để kiểm tra độ bền. Sửa ở notebook train thì phải sửa cả ở đây |

## 4. Các bước xử lý

### Bước 1. Danh mục thiết bị

Ghép địa chỉ MAC với tên và loại thiết bị. Hai gateway cùng model được gộp thành một nhóm, để luôn nằm cùng phía khi chia dữ liệu. Router, máy điều khiển và laptop đóng vai nạn nhân không được tính là thiết bị cần xét.

### Bước 2. Đọc dữ liệu thô

- **pcap:** `tshark` xuất thời gian, MAC, IP, giao thức, cổng, cờ TCP, loại ICMP và độ dài. Chỉ dùng phần đầu gói, **không đọc nội dung**. Giữ gói IPv4 và gói hỏi ARP.
- **conntrack:** bộ đếm của mỗi luồng là số cộng dồn, nên lấy **hiệu số giữa hai bản chụp** liền nhau để ra số gói mỗi giây. Chỉ tính luồng UDP từ thiết bị trong nhà ra ngoài.

Thời gian luôn lấy từ gói tin, vì ngày ghi trong tên của nhiều phiên cũ là ngày dự kiến, không phải ngày thu.

### Bước 3. Làm sạch gói

- Bỏ traffic của công cụ đo (máy điều khiển, SSH vào router).
- **Khử bản sao:** router bắt mỗi gói tấn công hai lần, một lần khi vào và một lần khi chuyển tiếp. Chỉ giữ gói có MAC nguồn là chính thiết bị. Không khử thì tốc độ bị đếm gấp đôi.
- Tách traffic **ra ngoài** và traffic **trong mạng nội bộ**.

![Tốc độ SYN flood trước và sau khi khử bản sao](hinh_tien_xu_ly/2_khu_ban_sao.png)

### Bước 4. Xác định tấn công

File mô tả phiên (manifest) có lỗi về MAC và thời điểm, nên khoảng tấn công được **suy ra từ chính dữ liệu**:

- **Flood:** đếm số gói mỗi giây tới IP nạn nhân. Flood bắt đầu khi tốc độ vượt 25% mức cao (phân vị 95) và giữ được. Dưới 10 gói/giây thì không coi là flood.
- **Quét mạng:** bắt đầu từ lần dò thứ 5. Im lặng quá 30 giây thì tính là đoạn quét khác.

### Bước 5. Đếm theo (thiết bị, giây) và gán nhãn

Mỗi dòng là một thiết bị trong một giây, tổng cộng 1.578.163 dòng. Giây không có gói được điền 0. Giây không có conntrack bao phủ thì bị **loại**, vì đó là thiếu số liệu chứ không phải bằng 0.

10.132 giây ở ranh giới tấn công, hoặc không rõ ràng, mang nhãn `ignore`. Chúng không được làm nhãn khi train, nhưng vẫn nằm trong cửa sổ làm ngữ cảnh.

### Bước 6. Tính đặc trưng

Từ bộ đếm tính ra 27 đặc trưng (mục 5) theo ba quy tắc:

- **Số đếm** được lấy `log(1 + x)`, vì giá trị trải từ 0 tới hàng trăm.
- **Tỉ lệ** chia cho `max(mẫu số, 1)` để không chia cho 0.
- **Tỉ lệ trả lời** được cắt ở mức 2 để một giá trị lạ không lấn át.

### Bước 7. Cắt cửa sổ

Mỗi thiết bị, mỗi giây có một cửa sổ. Hai nhánh dùng độ dài khác nhau nhưng **cùng kết thúc tại một giây**:

| | Nhánh A (pcap) | Nhánh B (conntrack) |
|---|---|---|
| Độ dài | **10 giây** cuối | **30 giây** cuối |
| Bước trượt | 1 giây | 1 giây |
| Vì sao | SYN flood và ICMP flood hiện rõ chỉ sau vài giây | Thiết bị bình thường cũng có lúc bắn UDP không ai trả lời (dò đường kết nối), nhưng chỉ vài giây. Flood thì kéo dài |

- **Nhãn là nhãn của giây cuối,** để mô hình học phát hiện sớm. Cửa sổ có giây cuối là `ignore` bị bỏ.
- **Đủ 30 giây liên tiếp mới có cửa sổ.** Cửa sổ không vắt qua chỗ mất dữ liệu, nên 29 giây đầu của mỗi đoạn không có cửa sổ nào (mất khoảng 2–3% dữ liệu).
- **Quét mạng diễn ra chậm,** nên 4 đặc trưng nội bộ đã cộng dồn sẵn 60 giây gần nhất. Với riêng chúng, cửa sổ 10 giây thực ra nhìn được khoảng 70 giây.

Kết quả là 1.534.682 cửa sổ.

### Bước 8. Giảm mẫu nhàn rỗi

Khoảng 85% số giây `normal` của nhóm `main` không có gói nào gửi ra ngoài trong pcap. Cửa sổ mà cả hai nhánh đều trống chỉ được giữ 10%, mỗi cửa sổ giữ lại mang trọng số 10 để số lần báo nhầm mỗi giờ vẫn tính đúng. Còn lại **1.415.014 cửa sổ**.

### Bước 9. Chuẩn hóa

Mỗi đặc trưng được trừ trung bình rồi chia độ lệch chuẩn. Hai số này tính **chỉ trên tập train**, để thông tin của tập test không lọt vào. Phép chuẩn hóa nằm trong mô hình, nên khi triển khai chỉ cần đưa vào đặc trưng chưa chuẩn hóa.

Ở lần train mới, hai số này được tính trên **bản tăng cường đầu tiên** của tập train (bước 10), không phải trên dữ liệu gốc. Trong dữ liệu gốc, `avg_size_out` gần như luôn rất nhỏ, độ lệch chuẩn chỉ khoảng 80 byte. Nếu giữ nguyên, một gói 1.400 byte sẽ thành giá trị rất lớn, cách trung bình khoảng 17 lần độ lệch chuẩn. Mô hình v3 vẫn dùng hai số tính trên dữ liệu gốc.

### Bước 10. Tăng cường dữ liệu (chỉ khi train)

Dữ liệu thật chỉ có flood tốc độ đều, gói nhỏ (SYN khoảng 54 byte, ICMP khoảng 106 byte), và quét rất chậm. Mỗi epoch, cửa sổ được biến đổi ngẫu nhiên từ bản gốc, bằng hai hàm trong [train_model.ipynb](../Code/NoteBook/train_model.ipynb):

1. **`augment`** (đã có ở v3), chỉ cho cửa sổ tấn công: làm chậm, cho server UDP trả lời một phần nhỏ, ghép thành "vừa bắt đầu", cộng thêm luồng stream thật, đổi tốc độ quét, tráo đặc trưng nội bộ.
2. **`diversify`** (mới), chạy sau `augment`: làm đa dạng hình dạng gói ở nhánh A. Nhánh B không đổi.

Các phép của `diversify`:

| Phép biến đổi | Lớp | Xác suất | Khoảng giá trị | Vì sao |
|---|---|---|---|---|
| Thêm payload (`add_payload`) | `syn`, `icmp` | 0,6 | 75%: 0–1.460 byte. 25%: 1.500–65.000 byte, gói bị phân mảnh, tổng không quá 10.000 gói/giây | Flood thu ở nhà chỉ có gói nhỏ, nên v3 bỏ sót flood gói lớn |
| Đổi cách server trả lời (`answer_flood`) | `syn`, `icmp` | 0,5 | 25% im lặng, 35% trả lời hết, 40% trả lời một phần. Với SYN, một nửa trả lời bằng SYN‑ACK, một nửa bằng RST | Ở nhà, server đáp gần hết SYN và gần như không đáp ping |
| Đổi máy tấn công (`attacker_stack`) | `syn` | 0,3 bỏ RST; 0,4 dùng lại cổng nguồn | Bỏ hết RST tự sinh; số luồng mới còn 0–100% | Công cụ giả mạo nguồn không gửi RST. Có công cụ dùng lại cổng nguồn |
| Thêm luồng tải lên (`add_upload`) | mọi lớp, kể cả `normal` | 0,25 | 20–3.000 gói/giây, 500–1.514 byte. Khoảng một nửa bắt đầu giữa cửa sổ | Để mô hình không học "gói lớn = tấn công" |

- **Tốc độ flood không được tăng.** `diversify` giữ nguyên số gói SYN hoặc ping mỗi giây; phân mảnh chỉ làm tăng tổng số gói. Phép làm chậm cũ vẫn giữ: xác suất 0,5, chậm tối đa 16 lần, không xuống dưới 5 gói/giây.
- **Vì sao phải thêm luồng tải lên cho cả `normal`?** Trong 141.766 cửa sổ `normal` của tập train, chỉ 1 cửa sổ có giây cuối vừa gửi gói trung bình trên 400 byte, vừa nhanh hơn 50 gói/giây. Nếu chỉ flood có gói lớn, mô hình sẽ học "gói lớn = tấn công" và báo nhầm khi thiết bị tải dữ liệu lên. Đây là phép duy nhất làm thay đổi cửa sổ `normal`.
- **Tập val** có thêm một bản tăng cường của các cửa sổ tấn công và 5.000 cửa sổ `normal` có luồng tải lên, để chọn epoch. Dữ liệu test không bị sửa.
- **Dữ liệu hiệu chỉnh int8** lấy từ chính tập train đã tăng cường (`train_model.ipynb` lưu ra `calib_*.npz`), để khoảng giá trị của bản int8 chứa được gói lớn.
- **Không trộn dữ liệu ngoài.** Mọi cửa sổ đều bắt đầu từ số đo ở nhà, nhưng phần payload và luồng tải lên là mô phỏng.

### Cửa sổ khi triển khai

Chương trình C++ giữ đúng cách cắt cửa sổ ở bước 7, để dữ liệu lúc chạy thật giống dữ liệu lúc train:

| | Giá trị |
|---|---|
| Đầu vào mỗi lần dự đoán | 10 giây pcap và 30 giây conntrack gần nhất |
| Tần suất | Mỗi giây một dự đoán cho mỗi thiết bị |
| Khởi động | 30 giây liên tiếp cho mỗi thiết bị. Mất một giây thì đếm lại từ đầu |
| Điều kiện cảnh báo flood | 3 giây liên tiếp bị dự đoán là tấn công (`--k 3`), và tốc độ trung bình 3 giây cuối từ 10 gói/giây (`--min-pps 10`) |
| Điều kiện cảnh báo quét mạng | 3 giây liên tiếp bị dự đoán là `scan`. Không xét tốc độ, vì quét rất chậm |

- **Không phải chờ hết cửa sổ.** Sau khi khởi động xong, cảnh báo flood sớm nhất là ở giây tấn công thứ 3. Quét mạng cần gõ đủ nhiều đích mới lộ ra, nên thường mất khoảng 25 giây.
- **Muốn đổi độ dài cửa sổ** thì phải tạo lại đặc trưng và train lại, vì độ dài gắn liền với file `.tflite`.
- **C++ chạy đúng mô hình v3** từ ngày 23/12/2026: đủ 27 đặc trưng và 5 lớp như trong tài liệu này. Nó vẫn chạy v3 cho tới khi mô hình mới (bước 10) được đánh giá xong.

Mã nguồn: [detector.cpp](../Code/C++/src/detector.cpp).

## 5. Các đặc trưng và lý do chọn

Cách đọc hai cột số:

- **Bình thường → tấn công:** giá trị trung vị đổi về đơn vị thật. Phần bình thường của đặc trưng 1–16 và nhánh B chỉ tính những giây có traffic. Số trong ngoặc là phân vị 99 của traffic bình thường.
- **AUC:** một mình đặc trưng đó tách lớp tấn công khỏi bình thường tốt tới đâu. 0,5 là đoán mò, 1,0 là tách hoàn toàn. Chỉ tính trên các cửa sổ có traffic ở nhánh của đặc trưng đó, trong nhóm `main`.

### 5.1. Nhánh A, traffic ra ngoài (16 đặc trưng)

| # | Đặc trưng | Ý nghĩa | Bình thường → tấn công | AUC | Vì sao dùng |
|---|---|---|---|---|---|
| 1 | `pkts_out` | gói gửi ra | 1 (33) → SYN 125, ICMP 149 | 1,00 SYN, ICMP | Flood làm số gói tăng vọt |
| 2 | `bytes_out` | byte gửi ra | 66 (7.982) → SYN 6.858, ICMP 15.794 | 1,00 SYN, ICMP | Đi cùng số gói, phân biệt gói nhỏ dồn dập với truyền dữ liệu |
| 3 | `pkts_in` | gói nhận về | 1 (13) → SYN 61, ICMP 1 | 0,97 SYN | Cho biết traffic một chiều hay hai chiều |
| 4 | `avg_size_out` | cỡ gói trung bình | 54 (1.158) → SYN 54, ICMP 106 byte | 0,97 ICMP | Flood thu ở nhà dùng gói nhỏ, cỡ cố định. Flood khác có thể dùng gói lớn (mục 7) |
| 5 | `syn_out` | gói SYN (mở kết nối) | 0 (6) → SYN 65 | 1,00 SYN | Dấu hiệu trực tiếp của SYN flood |
| 6 | `syn_share` | tỉ lệ SYN trong gói ra | 0 (1,0) → SYN 0,50 | 0,98 SYN | Kết nối bình thường có nhiều gói dữ liệu sau mỗi SYN |
| 7 | `rst_share` | tỉ lệ RST (hủy kết nối) | 0 (0,67) → SYN 0,48 | 0,97 SYN | Máy flood không định kết nối thật, nên hủy ngay khi server trả lời |
| 8 | `synack_per_syn` | SYN‑ACK nhận / SYN gửi | 0 (1,0) → SYN 0,99 | 0,93 SYN | Server có đáp lại hay không. Ở dữ liệu này server đáp gần hết |
| 9 | `icmp_echo_out` | gói ping gửi ra | 1 (1) → ICMP 149 | 1,00 ICMP | Dấu hiệu trực tiếp của ICMP flood |
| 10 | `echo_share` | tỉ lệ ping trong gói ra | 0,2 (1,0) → ICMP 1,0 | 0,95 ICMP | Khi flood, gần như mọi gói đều là ping |
| 11 | `reply_per_echo` | ping được trả lời / ping gửi | 1 (1) → ICMP 0 | 0,67 ICMP | Camera ping kiểm tra mạng thì có trả lời, flood thu ở nhà thì không |
| 12 | `udp_out` | gói UDP thấy trong pcap | 0 (20) → UDP 0 (*) | 0,80 UDP | Thấy phần UDP không bị offload |
| 13 | `udp_reply_ratio` | UDP nhận / UDP gửi | 0 (1,0) → UDP 0 (*) | 0,52 UDP | UDP có được trả lời không. Yếu ở nhánh này, nhánh B đo tốt hơn |
| 14 | `top1_share` | phần gói dồn vào một IP | 1 (1) → 1 | 0,90 SYN, ICMP | Flood dồn vào một đích. Chỉ có ý nghĩa khi đi cùng số gói lớn |
| 15 | `n_dst_ip` | số IP đích khác nhau | 1 (8) → 1 | 0,89 SYN, ICMP | Người dùng thật đi tới nhiều đích cùng lúc |
| 16 | `newflow_share` | tỉ lệ gói mở luồng mới | 0 (1,0) → SYN 0,48 | 0,97 SYN | SYN flood mở kết nối mới liên tục |

(*) Trung vị bằng 0 vì phần lớn UDP flood bị offload. Trong 75% số giây UDP flood, pcap thấy chưa tới một nửa số gói mà conntrack đếm được. Đây là **lý do phải có nhánh B**.

### 5.2. Nhánh A, traffic trong mạng nội bộ (4 đặc trưng)

Quét cổng diễn ra bên trong mạng và rất chậm (phần lớn 0,2–4 gói/giây), nên 16 đặc trưng trên gần như không thấy gì (AUC 0,50–0,53). Dấu hiệu của quét là **chạm vào nhiều đích khác nhau và gần như đích nào cũng từ chối**. Bốn đặc trưng này đếm trong 60 giây gần nhất.

| # | Đặc trưng | Ý nghĩa | Bình thường → quét | AUC | Vì sao dùng |
|---|---|---|---|---|---|
| 17 | `lan_targets` | số đích (IP, cổng) đã thử | 0 (4) → 10 | 0,97 | Quét cổng thử nhiều cổng khác nhau |
| 18 | `lan_refused` | số đích từ chối | 0 (1) → 10 | 0,98 | Phần lớn cổng bị quét là cổng đóng |
| 19 | `lan_refused_share` | đích từ chối / max(đích đã thử, 5) | 0 (0,2) → 1,0 | 0,98 | Phân biệt quét với điện thoại xem camera: cũng nhiều đích nhưng ít bị từ chối |
| 20 | `lan_arp` | số IP khác nhau bị hỏi bằng ARP | 1 (3) → 2 | 0,80 | Quét ping vào IP trống chỉ để lại dấu vết ở ARP |

![Máy quét so với camera đang được xem trong mạng nội bộ](hinh_tien_xu_ly/5_quet_mang.png)

### 5.3. Nhánh B, UDP từ conntrack (7 đặc trưng)

| # | Đặc trưng | Ý nghĩa | Bình thường → UDP flood | AUC | Vì sao dùng |
|---|---|---|---|---|---|
| 1 | `ct_unrep_pps` | gói trên luồng chưa có trả lời | 0 (47) → 104 | 0,99 | Flood vào server không trả lời |
| 2 | `ct_unrep_flows` | số luồng chưa có trả lời | 0 (45) → 1 | 0,90 | Flood dồn vào ít luồng, ứng dụng ngang hàng (P2P) mở nhiều luồng |
| 3 | `ct_top1_share` | phần của luồng lớn nhất | 0 (1) → 1 | 0,97 | Mức tập trung vào một đích |
| 4 | `ct_new_flows` | số luồng UDP mới | 0 (6) → 0 | 0,59 | Dò đường kết nối mở nhiều luồng mới, flood giữ một luồng |
| 5 | `ct_oneway_pps` | gói trên luồng gần như một chiều | 0 (48) → 104 | 0,99 | Vẫn đúng khi server trả lời lác đác (dưới 1/10) |
| 6 | `ct_udp_out_pps` | mọi gói UDP gửi ra | 5 (414) → 104 | 0,93 | Cho mô hình biết thiết bị đang truyền nhiều hay ít |
| 7 | `ct_udp_reply_ratio` | UDP nhận / UDP gửi | 1 (2) → 0 | 0,93 | Video, họp trực tuyến có trả lời đều, flood thì không |

Hình dưới cho thấy vì sao không thể chỉ đếm số gói. Camera đang stream gửi UDP nhiều gần bằng flood (đường xám). Khác biệt nằm ở số gói **một chiều** (đường màu).

![UDP flood so với camera stream ra ngoài](hinh_tien_xu_ly/4_flood_udp_va_stream.png)

## 6. Vì sao chọn bộ đặc trưng này

1. **Bám theo cơ chế tấn công.** Mỗi lớp có dấu hiệu riêng: SYN dày và bị hủy ngay, ping dày và thường không được trả lời, UDP một chiều kéo dài, nhiều đích nội bộ từ chối.
2. **Số đếm đi cùng tỉ lệ.** Chỉ có số đếm thì truyền video cũng giống flood. Chỉ có tỉ lệ thì một gói ping lẻ cũng giống ICMP flood: trong hình dưới, camera bình thường có `echo_share` bằng 1 đúng ở những giây nó ping kiểm tra mạng.
3. **Router tính được.** Chỉ cần bộ đếm cho mỗi thiết bị mỗi giây, không đọc nội dung gói, nên dùng được cả với traffic mã hóa.
4. **Là chuỗi thời gian.** Mô hình thấy được tấn công bắt đầu và kéo dài ra sao, thay vì chỉ nhìn một giây.

![Cửa sổ 10 giây của nhánh A theo từng lớp](hinh_tien_xu_ly/3_cua_so_nhanh_pcap.png)

**Những thứ cố ý không đưa vào,** vì mô hình sẽ học thuộc phòng thí nghiệm thay vì học hành vi:

| Không dùng | Lý do |
|---|---|
| IP, MAC, loại thiết bị | Luôn cùng vài máy đi tấn công, tới cùng một IP nạn nhân |
| Số cổng, TTL, số gói tới nạn nhân | Là đường tắt dẫn thẳng tới nhãn trong bộ dữ liệu này |
| Giờ, ngày | Các phiên tấn công dồn vào vài ngày thu |
| Cỡ gói UDP ở nhánh B | Công cụ luôn gửi gói khoảng 92 byte |

![AUC của từng đặc trưng theo từng lớp](hinh_tien_xu_ly/6_auc_tung_dac_trung.png)

## 7. Hạn chế cần biết

- **Chưa thử bỏ từng đặc trưng rồi train lại ở v3.** AUC chỉ xét từng đặc trưng một mình, nên chưa chứng minh được đặc trưng nào là bắt buộc. Nếu cần rút gọn, nên thử bỏ trước các đặc trưng yếu: `udp_reply_ratio` (0,52), `ct_new_flows` (0,59), `reply_per_echo` (0,67).
- **Còn hai đường tắt.** `lan_arp` có AUC 0,89 với cả ba loại flood chỉ vì các phiên flood được thu lúc mạng yên ắng; khi train đã giảm bớt bằng cách tráo đặc trưng nội bộ. `avg_size_out` có thể học theo cỡ gói cố định của công cụ tấn công; bước 10 giảm bớt bằng cách đổi cỡ gói flood và thêm luồng tải lên cho mọi lớp.
- **Flood gói lớn mới chỉ là mô phỏng.** Trên phần giữ lại của bộ dữ liệu công khai TII‑SSRC‑23, v3 bắt được 15/15 đợt SYN flood gói nhỏ, nhưng chỉ 6/40 đợt SYN/ICMP flood có gói từ 150 byte. Cách tăng cường mới nhằm sửa lỗi này, nhưng chưa được kiểm tra trên flood gói lớn thật. Vẫn cần thu thêm SYN flood và ICMP flood có payload khoảng 500 byte và 1.400 byte.
- **Dữ liệu từ một nhà,** và chỉ có một phiên Normal vừa có conntrack mỗi giây vừa có camera stream ra ngoài.
- **Lớp UDP chỉ có 4 phiên, thu cùng ngày 21/12.** Nhóm `old` không có UDP, nên chưa kiểm tra được UDP flood ở ngày khác.
- **Dò mật khẩu telnet không học được.** Khoảng 70 giây mới có một kết nối, nên máy tấn công trong các phiên này mang nhãn `ignore`.

## 8. File kết quả và cách chạy lại

Dữ liệu và kết quả mô hình nằm ở hai thư mục riêng. Cả hai đều không được đưa lên git.

**Dữ liệu:** `Data/After_Process/smarthome_v3/`

| File | Nội dung |
|---|---|
| `devices.csv`, `sessions_clean.csv`, `attack_events.csv` | Danh mục thiết bị, thời gian thật của phiên, các khoảng tấn công |
| `counters_device_second.parquet` | Bộ đếm và nhãn theo (thiết bị, giây) |
| `features/features_device_second.parquet` | 27 đặc trưng theo (thiết bị, giây) |
| `features/windows.npz` | `X` (1415014, 10, 20), `X_ct` (1415014, 30, 7), nhãn `y`, trọng số |
| `features/windows_meta.parquet` | Phiên, thiết bị, thời điểm của từng cửa sổ |
| `features/splits.npz` | Chỉ số train / val / test, trung bình và độ lệch chuẩn của mỗi cách chia. Hai số này tính trên dữ liệu gốc, dùng cho v3; lần train mới tính lại (bước 9) |

**Kết quả mô hình:** `Output_Model/smarthome_v3/`

| Thư mục | Nội dung |
|---|---|
| `models/`, `evaluation/` | Mô hình v3 (seed 42) và kết quả đánh giá v3 |
| `models_cnn_lstm/tcn_holdout_s44*` | Mô hình v3 đang chạy trong C++ (seed 44), dùng làm mốc so sánh |
| `models_aug/`, `models_aug/int8/` | Mô hình train với cách tăng cường mới, dữ liệu hiệu chỉnh, và bản int8. Có sau khi chạy lại `train_model.ipynb`, `quantize_model.ipynb` |
| `evaluation_aug/` | Kết quả đánh giá mô hình mới. Có sau khi chạy lại `evaluate_model.ipynb` |
| `export/` | Mô hình v3 đang chạy trong C++ (seed 44), dạng ONNX (`tcn_v3_s44.onnx`) và TensorFlow SavedModel (`tcn_v3_s44_savedmodel/`) |

**Tạo lại dữ liệu:** chạy `data_processing.ipynb` rồi `feature_extraction.ipynb`. Hai notebook sẽ ghi đè các file dữ liệu ở trên, không đụng tới các thư mục mô hình và đánh giá.

**Train với cách tăng cường mới:** chạy [train_model.ipynb](../Code/NoteBook/train_model.ipynb), rồi [quantize_model.ipynb](../Code/NoteBook/quantize_model.ipynb), rồi [evaluate_model.ipynb](../Code/NoteBook/evaluate_model.ipynb). Nếu `splits.npz` có trước khi loại laptop thu dữ liệu (24/12/2026) thì chạy lại `feature_extraction.ipynb` trước; `data_processing.ipynb` không cần chạy lại.
