# Tiền xử lý dữ liệu cho model

Đọc pcap và conntrack trong `Data/after_process/`, xử lý ngoại lệ, rồi tạo dữ liệu train/test trong `Data/smarthome_v4/`. Dữ liệu gốc chỉ được đọc.

**Nguyên tắc:** dữ liệu phải giống những gì router thấy khi chạy bình thường, tức là **offload bật**. Bộ đếm và đặc trưng được tính theo cùng quy tắc với code C++ trong `Deploy/`.

## Chạy

```sh
pip install numpy pandas pyarrow
python3 run.py      # tạo dữ liệu
python3 check.py    # kiểm tra kết quả
```

Chạy được cả trên máy cá nhân lẫn server mà không phải sửa gì. Trên server (có thư mục `Data/After_Process`), dữ liệu gốc nằm ở `Data/Raw/after_process/` và kết quả ở `Data/After_Process/smarthome_v4/`; các đường dẫn bên dưới viết theo máy cá nhân.

`run.py` lưu kết quả từng phiên trong `_cache/` và chỉ làm lại phiên nào có dữ liệu hoặc code thay đổi. Đặt `WORKERS=8 python3 run.py` để chạy nhiều tiến trình hơn (mặc định 4).

## Ngoại lệ và cách xử lý

| Ngoại lệ | Xử lý | Ở đâu |
|---|---|---|
| 5 phiên thu lúc tắt offload: pcap thấy cả luồng, khác lúc chạy thật | Tự nhận ra, rồi giả lập offload bật: pcap giữ 3 gói đầu mỗi luồng UDP, 4 gói đầu mỗi luồng TCP và mọi gói SYN/FIN/RST; conntrack cập nhật theo nhịp 1,04 giây | `clean.py`, `conntrack.py` |
| Bản chụp conntrack đầu sót tới 32% số luồng, bản sau tăng vọt giả | 3 bản đầu chỉ lấy mốc | `conntrack.py` |
| Giờ bản chụp bị cắt xuống giây nguyên, tạo khoảng "hở 2 giây" giả | Dựng lại giờ thật từ `uptime` | `conntrack.py` |
| Bản chụp hở thật quá 2 giây, hoặc bị cắt cuối file | Đánh dấu thiếu (`ok_ct = False`), không điền 0 | `conntrack.py` |
| UDP flood không có trong pcap | Nhãn `udp` chỉ lấy từ conntrack từng giây. Phiên chỉ có conntrack đầu/cuối: máy bắn UDP là `ignore` cả phiên, các máy khác vẫn dùng | `labels.py`, `run.py` |
| Thiết bị mất Wi-Fi, rút điện, ra khỏi nhà | `absent = True`, nhãn `ignore`, không tính là normal im lặng | `clean.py` |
| Router treo, tcpdump mất gói | `ok_pcap = False` | `clean.py`, `ngoai_le.json` |
| Router, máy điều khiển, máy thu, máy chứa nạn nhân | Bỏ. Máy thu nhận ra bằng lượng SSH với router, vì có hai máy thu khác nhau | `clean.py` |
| Gói bị bắt hai lần khi qua router | Chỉ tính gói có MAC nguồn là thiết bị | `clean.py` |
| Giờ và máy tấn công trong manifest sai | Đo lại từ dữ liệu, không dùng khoảng giờ trong manifest | `labels.py` |
| Máy bắn SYN còn giữ hàng trăm kết nối sau khi ngừng bắn | `ignore` tới hết phiên | `labels.py` |
| Quét chậm: nhiều giây không có gói dò | Là `scan` khi 60 giây gần nhất có từ 5 cổng khác nhau (quét ping: 10 địa chỉ) | `labels.py` |
| Dò mật khẩu telnet (R6): khoảng một kết nối mỗi phút | Máy tấn công là `ignore`; model không học phát hiện loại này | `labels.py` |
| Phiên quét dài 9 giờ lấn át phiên khác | Tối đa 3.600 cửa sổ mỗi (phiên, thiết bị, nhãn), có trọng số bù; phiên chỉ có conntrack đầu/cuối tối đa 600 | `windows.py` |

Ngoại lệ mà quy tắc không tự nhận ra được ghi trong `ngoai_le.json`. Thêm phiên mới thì chỉ cần chép vào `Data/after_process/` rồi chạy lại `run.py`.

## Kết quả trong `Data/smarthome_v4/`

| File | Nội dung |
|---|---|
| `counters_device_second.parquet` | Bộ đếm và nhãn theo (phiên, thiết bị, giây) |
| `exceptions.csv` | Mọi ngoại lệ đã xử lý: phiên, thiết bị, từ giây nào tới giây nào, lý do |
| `attack_events.csv` | Các đợt tấn công đo được |
| `sessions_clean.csv`, `devices.csv` | Danh sách phiên (giờ thật) và thiết bị |
| `features/windows.npz`, `windows_meta.parquet`, `splits.npz` | Đầu vào của `train_model.ipynb`, cùng định dạng với bản v3 |

**Chia tập:** chỉ phiên có conntrack từng giây được dùng để train/val/test (`main = True`), cộng máy quét ping của R1. Mỗi phiên nằm trọn trong một tập. Phiên chỉ có conntrack đầu/cuối nằm trong `old__idx`: dùng để kiểm tra SYN, ICMP, quét và báo nhầm, **không** dùng để đánh giá UDP, vì nhánh conntrack của chúng bị thiếu.

## Khác với code C++ trên router

Pipeline lấy mốc từ 3 bản chụp đầu, C++ hiện lấy 1. Chỉ ảnh hưởng vài giây đầu sau khi bật chương trình.
