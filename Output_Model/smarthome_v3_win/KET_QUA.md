# Kết quả thử cửa sổ dài hơn

> **Đã dọn ngày 24/12/2026.** Các mô hình trượt, code thử và bảng trung gian đã xóa, nên các đường dẫn nhắc bên dưới không còn. Chỉ giữ báo cáo này, `KE_HOACH.md`, confusion matrix và mô hình 10/30 seed 42 train không có `laptop_03` (`loc78/w10_30_s42*`).

**Kết luận cuối của cả thử nghiệm: giữ 10/30.** Cả hai lượt đều trượt C1. Lượt 2 (mục 11), train lại không có `laptop_03`, chọn 30/60 seed 43 và còn trượt thêm chặn 4 (bộ ngoài). Phần dưới đây nói về lượt 1.

Cặp được chọn bằng val ở lượt 1 là 30/60 seed 42. Nó trượt C1 và chặn 5: báo nhầm ngày khác ở sàn 10 là 11 đợt (float32) và 9 đợt (int8), trong khi ngưỡng là 7. Theo mục 6.3, trượt một mục là giữ 10/30. Chặn 4 (bộ ngoài) đã chấm xong và đạt, nhưng không đổi được kết luận này.

Mục 1–9 là **lượt 1**: 12 mô hình train và chấm có `laptop_03`. Bỏ `laptop_03` khi chấm (mục 10) thì kết luận vẫn là giữ 10/30. Mục 11 là **lượt 2**.

- **Được:** báo nhầm UDP trên test giảm rõ, từ 22/36/45 xuống 7/8/11 đợt (seed 42/43/44). Không mất lượt tấn công nào, độ trễ không đổi. Trên bộ ngoài, báo giả quét giảm từ 39 xuống 11 đợt (float32) và từ 28 xuống 7 (int8), nhưng **mức giảm này không lặp lại ở lượt 2**.
- **Không được:** báo nhầm SYN ở ngày khác, lý do chính để thử cửa sổ dài, gần như không giảm. Không cặp dài nào đạt C1.

## 1. Chọn cặp bằng val (24/12/2026, 13:41)

**Được chọn: 30/60, seed 42.** Mốc so sánh 10/30 dùng seed 42. Lựa chọn ghi trong `cham/ket_qua/chon_cap/lua_chon.json`, trước khi in bất kỳ số test nào.

Đợt báo nhầm trên val: luật C++, sàn 10 gói/giây, float32, 92.212 giây mỗi mô hình. Không có đợt SYN hay ICMP nào.

| Cặp | Seed | Báo nhầm | UDP | Quét | Bắt tấn công | `best_val` |
|---|---|---|---|---|---|---|
| 10/30 | **42** | 22 | 20 | 2 | 7/7 | 0,9838 |
| | 43 | 41 | 39 | 2 | 7/7 | 0,9758 |
| | 44 | 40 | 38 | 2 | 7/7 | 0,9778 |
| 30/30 | **42** | 16 | 14 | 2 | 7/7 | 0,9902 |
| | 43 | 19 | 13 | 6 | 7/7 | 0,9892 |
| | 44 | 29 | 27 | 2 | 7/7 | 0,9821 |
| **30/60** | **42** | 9 | 7 | 2 | 7/7 | 0,9961 |
| | 43 | 15 | 12 | 3 | 7/7 | 0,9948 |
| | 44 | 16 | 9 | 7 | 7/7 | 0,9954 |
| 60/60 | 42 | 14 | 11 | 3 | 7/7 | 0,9949 |
| | 43 | 16 | 9 | 7 | 7/7 | 0,9947 |
| | **44** | 13 | 11 | 2 | 7/7 | 0,9951 |

In đậm: seed có `best_val` cao nhất của mỗi cặp.

| Cặp | Tổng 3 seed | So với 10/30 | Thấp hơn ở cả 3 seed | Đủ điều kiện |
|---|---|---|---|---|
| 10/30 | 103 | | | |
| 30/30 | 64 | −38% | có | có |
| **30/60** | **40** | −61% | có | có |
| 60/60 | 43 | −58% | có | có |

Lý do: cả ba cặp dài đều đủ điều kiện, 30/60 có tổng thấp nhất. 60/60 chỉ cao hơn 7,5%, dưới mức 10%, nên theo quy tắc cũng lấy cặp ngắn hơn là 30/60.

**Đã xem trước số val.** Lúc 13:23 người điều phối đã xem số báo nhầm trên val (không xem test) của 10 trong 12 mô hình, khi hai mô hình seed 44 của 30/60 và 60/60 chưa xong. Tiêu chí ở `KE_HOACH.md` mục 6 và 8 được sửa lần cuối lúc 11:52, trước mô hình đầu tiên (12:28), và không đổi sau đó.

**Hạn chế của bước này**
- Val gần như chỉ đo một nguồn: UDP của `laptop_01` chiếm 97/103 đợt của 10/30, trong đó 88 đợt thuộc một phiên. Ba seed không thay được cho nhiều nguồn khác nhau.
- Val không có đợt báo nhầm SYN nào, nên chưa nói được gì về vấn đề SYN.
- Phần còn lại là camera bị báo nhầm thành quét, đều trong phiên `A8_stealth_gateway_rep2_2026-12-08`: 6 đợt ở 10/30, 10 ở 30/30, 12 ở 30/60 và 12 ở 60/60 (cộng 3 seed). Cặp dài không giảm loại này, có thể còn tăng.

## 2. Bảng tiêu chí của 30/60 seed 42 (mục 6.2)

| | Nội dung | Kết quả | Ngưỡng | |
|---|---|---|---|---|
| **C1** | Báo nhầm ngày khác, sàn 10, seed được chọn | 11 | ≤ 7 | **KHÔNG ĐẠT** |
| **C1** | Như trên, từng seed 42/43/44 | 11 / 13 / 8 | mỗi seed ≤ 10 | **KHÔNG ĐẠT** |
| **C1** | Trung bình 3 seed giảm so với 10/30 (10 / 19 / 12) | 3,0 | ≥ 5 | **KHÔNG ĐẠT** |
| C2 | Bắt tấn công, sàn 10: test flood, quét; ngày khác flood, quét | 3/3, 5/5, 30/30, 44/44 | đủ | ĐẠT |
| C2 | Bắt tấn công, sàn 20 | 3/3, 5/5, 30/30, 44/44 | đủ | ĐẠT |
| C3 | Trễ trung vị flood test (sàn 20: 3) | 3 s | ≤ 5 s | ĐẠT |
| C3 | Trễ trung vị quét test (sàn 20: 13) | 13 s | ≤ 18 s | ĐẠT |
| C3 | Trễ trung vị quét ngày khác (sàn 20: 25,5) | 25,5 s | ≤ 31 s | ĐẠT |
| C3 | Flood ghép tốc độ gốc: SYN, ICMP, UDP | đều 2 s, bỏ lọt 0% | ≤ 5 s, ≤ 5% | ĐẠT |
| Chặn 1 | Báo nhầm test, sàn 10 | 7 | ≤ 27 (10/30 cùng seed: 22) | ĐẠT |
| Chặn 2 | Camera + gateway bị báo nhầm: test, ngày khác | 0, 0 | 0, 0 | ĐẠT |
| Chặn 3 | Báo nhầm ngày khác, sàn 20 | 5 | ≤ 5 (10/30 cùng seed) | ĐẠT |
| Chặn 4 | Ngoài, float32 sàn 10: flood TII để riêng (10/30: 56/56) | 56/56 | ≥ 55/56 | ĐẠT |
| Chặn 4 | Ngoài: đợt Gotham và Edge mà 10/30 bắt được, 30/60 mất | 0 | 0 | ĐẠT |
| Chặn 4 | Ngoài: quét lab để riêng (10/30: 166/170) | 162/170 | ≥ 161 | ĐẠT, chỉ dư 1 đợt |
| Chặn 4 | Ngoài: tổng báo giả syn + icmp + scan (10/30: 39) | 12 | ≤ 49 | ĐẠT |
| **Chặn 5** | int8: báo nhầm ngày khác, sàn 10 | 9 | ≤ 7 | **KHÔNG ĐẠT** |
| Chặn 5 | int8: bắt tấn công, sàn 10 và 20 | đủ 82/82 lượt | đủ | ĐẠT |
| Chặn 5 | int8: camera + gateway | 0, 0 | 0, 0 | ĐẠT |

### Bộ ngoài (chặn 4)

Bảng "MỌI ĐỢT", bỏ UDP, cả hai mô hình dùng seed 42. Chỉ cột float32 sàn 10 quyết định; int8 để tham khảo (`KE_HOACH.md` mục 8).

| 10/30 → 30/60 | float32 sàn 10 | int8 sàn 10 | int8 sàn 20 |
|---|---|---|---|
| Flood TII để riêng | 56/56 → 56/56 | 56/56 → 56/56 | **31/56 → 31/56** |
| Quét lab để riêng | 166 → 162 /170 | 165 → 160 /170 | 165 → 160 /170 |
| Gotham và Edge bắt được | 14/16 → 14/16 | 14/16 → 14/16 | 14/16 → 14/16 |
| Báo giả SYN + ICMP | 0 → 1 | 0 → 0 | 0 → 0 |
| Báo giả quét | 39 → 11 | 28 → 7 | 28 → 7 |

- **Lợi rõ nhất của 30/60 là ít báo giả quét, nhưng lượt 2 không lặp lại được (mục 11).** Phần giảm rải trên nhiều file (float32: `qos` 22 → 8, `cic22` 11 → 1, `unsw16` 6 → 2). Riêng 11 đợt `cic22` của 10/30 đều từ một thiết bị trong một file.
- **Cái giá là quét lab:** 30/60 mất 4 đợt (float32) và 5 đợt (int8) mà 10/30 bắt được, không có đợt nào ngược lại. Quét Gotham vẫn bắt đủ 5/5 nhưng báo chậm hơn, trung vị 17 giây so với 8 giây.
- **Ở sàn 20, cả hai mô hình cùng lọt đúng 25 đợt flood để riêng** (21 SYN, 4 ICMP). Tất cả đều có khoảng 10 gói SYN hoặc ICMP echo mỗi giây, dưới sàn; mô hình vẫn nhận đúng lớp, chỉ có sàn chặn cảnh báo.
  - 14 đợt thật sự chỉ có 10 gói/giây.
  - 11 đợt là gói lớn bị cắt mảnh. Chương trình chỉ đếm mảnh đầu, nên thấy 10 gói/giây trong khi thực tế là 40 gói/giây (7 đợt) hoặc 370 gói/giây, khoảng 4 Mbit/s (4 đợt).
- **Báo giả UDP, chỉ ghi lại vì UDP để ngoài đánh giá:** 30/60 nhiều hơn 10/30, 608 so với 538 đợt (float32) và 572 so với 521 (int8), gần như đều ở bộ `qos`. Mức giảm UDP thấy trên dữ liệu nhà không lặp lại ở đây.

## 3. Mọi mô hình trên dữ liệu nhà

Số đợt báo nhầm ở sàn 10 / sàn 20, luật C++. `cu_A_s44` và `cu_v3_s44` là hai mốc cũ 10/30, chỉ có float32. **Mọi mô hình, cả float32 và int8, đều bắt đủ 3/3 flood và 5/5 quét ở test, 30/30 và 44/44 ở ngày khác, tại cả hai sàn.**

| Mô hình | Test float32 | Test int8 | Ngày khác float32 | Ngày khác int8 |
|---|---|---|---|---|
| 10/30 s42 | 22 / 13 | 20 / 11 | 10 / 5 | 4 / 3 |
| 10/30 s43 | 36 / 13 | 11 / 5 | 19 / 7 | 15 / 7 |
| 10/30 s44 | 45 / 24 | 33 / 17 | 12 / 4 | 10 / 4 |
| 30/30 s42 | 9 / 3 | 5 / 2 | 11 / 5 | 8 / 5 |
| 30/30 s43 | 12 / 8 | 22 / 16 | 13 / 5 | 9 / 4 |
| 30/30 s44 | 16 / 13 | 14 / 10 | 12 / 5 | 6 / 3 |
| **30/60 s42** | **7 / 2** | **7 / 2** | **11 / 5** | **9 / 5** |
| 30/60 s43 | 8 / 2 | 8 / 2 | 13 / 5 | 9 / 5 |
| 30/60 s44 | 11 / 7 | 8 / 5 | 8 / 4 | 5 / 2 |
| 60/60 s42 | 7 / 2 | 7 / 2 | 14 / 7 | 9 / 5 |
| 60/60 s43 | 10 / 3 | 6 / 3 | 14 / 5 | 13 / 7 |
| 60/60 s44 | 8 / 3 | 7 / 2 | 17 / 6 | 14 / 5 |
| `cu_A_s44` | 15 / 8 | | 14 / 6 | |
| `cu_v3_s44` | 11 / 6 | | 2 / 2 | |

### Nguồn báo nhầm, float32, cộng 3 seed (mốc cũ: 1 seed), sàn 10 / sàn 20

| Tập | Phiên | Thiết bị, lớp | 10/30 | 30/30 | 30/60 | 60/60 | `cu_A` | `cu_v3` |
|---|---|---|---|---|---|---|---|---|
| Test | R4 quét UDP gateway_01 | laptop_01, UDP | 85/32 | 25/12 | 21/6 | 22/5 | 12/5 | 10/5 |
| Test | R6 telnet, 2 phiên | unknown_807655, quét | 18/18 | 12/12 | 5/5 | 3/3 | 3/3 | 1/1 |
| Ngày khác | **S6_peak_rep3** | **laptop_02, SYN** | **13/0** | **10/0** | **11/0** | **11/0** | 4/0 | 0/0 |
| Ngày khác | S7_churn_rep1 | laptop_01, SYN | 4/4 | 6/6 | 4/4 | 4/4 | 1/1 | 0/0 |
| Ngày khác | S4_wfh_rep1 và rep3 | laptop_03, SYN | 6/6 | 6/6 | 6/6 | 7/6 | 2/2 | 1/1 |
| Ngày khác | S4_wfh_rep1 | phone_01, quét | 3/3 | 3/3 | 3/3 | 3/3 | 1/1 | 1/1 |
| Ngày khác | A2_gateway_rep1, CL3_rep1, S6_rep2 | phone_03, SYN | 8/0 | 7/0 | 5/0 | 9/0 | 3/0 | 0/0 |
| Ngày khác | R2 (2 phiên), S1_quiet_rep1 | laptop_01, laptop_03, thiết bị lạ | 7/3 | 4/0 | 3/1 | 11/5 | 3/2 | 0/0 |

- **SYN của laptop_02 ở S6_peak_rep3 không giảm** (13 xuống 10–11 đợt, cộng 3 seed). Sàn 20 gói/giây xóa hết loại này ở mọi cặp, kể cả 10/30.
- **60/60 không tốt hơn 30/60 ở SYN**, dù cửa sổ A = 60 thấy được nhiều lần thử lặp lại nhất. Giả thuyết ở mục 1 của kế hoạch (thấy lặp lại thì bớt báo nhầm) không được dữ liệu này ủng hộ.
- **Camera bị báo nhầm thành quét:** 0 đợt trên test và ngày khác ở mọi mô hình, trừ 1 đợt ở 60/60 s43 int8 (camera_04, 19 giây sau một lượt flood SYN). Các đợt camera thấy trên val không lặp lại ở đây.
- Phần giảm UDP trên test đến từ một thiết bị trong một phiên, vẫn là laptop_01 như trên val. 30/30 đã giảm phần lớn (85 xuống 25), nên phần này chủ yếu nhờ nhánh A dài hơn.

## 4. Không đệm (chờ đủ cửa sổ rồi mới dự đoán)

30/60 và 60/60 cho cùng một kết quả ở mọi seed, float32 và int8:

| | Có đệm | Không đệm |
|---|---|---|
| Quét bắt được, ngày khác | 44/44 | **39/44** |
| Quét bắt được, test | 5/5 | 5/5 |
| Flood bắt được | 3/3 và 30/30 | 3/3 và 30/30 |
| Trễ trung vị quét test | 13 s | **42 s** (vượt ngưỡng 18 s) |
| Trễ trung vị quét ngày khác | 24–26 s | 49–51 s |
| Trễ flood ngày khác | 31 s | 61 s |

Báo nhầm không đổi. Vậy nếu sau này dùng cửa sổ 60 giây thì bắt buộc phải có phần đệm. 5 lượt mất đều là quét ngắn, dừng trước khi thiết bị có đủ 60 giây lịch sử. 30/30 không cần đệm.

## 5. Đo thêm, chỉ để mô tả

- **Cảnh báo kéo dài sau khi flood dừng** (mục 8.6, số giây trung vị / lớn nhất): 30/60 s42 là SYN 4/6, ICMP 2/4, UDP 4/5; 10/30 s42 là 2/2, 2/2, 3/4. Dài nhất trong mọi mô hình là 8 giây.
- **Flood ghép chậm 4 lần:** 30/60 s42 báo sau trung vị 2–3 giây, không bỏ lọt. Phép đo này không xét sàn; ở sàn 20, 21/33 lượt flood này có tốc độ dưới sàn.
- **Báo nhầm ngay sau tấn công:** chỉ có đợt camera_04 nói trên. Dữ liệu chỉ cho thấy được 2/74 lượt ở ngày khác, nên danh sách gần trống không chứng minh được gì.
- **Báo nhầm ở phần có đệm (`hist` 30–59):** không có ở sàn 10 và 20.

## 6. Phương án còn lại theo mục 6.3

10/30 với `--min-pps 20`: báo nhầm ngày khác còn 5 / 7 / 4 đợt (float32, 3 seed), không mất lượt tấn công nào ở nhà. Cái giá là không báo flood dưới 20 gói/giây: trên bộ ngoài, bản int8 lọt 25/56 đợt flood TII để riêng, trong khi sàn 10 không lọt đợt nào. Trong 25 đợt đó có 4 đợt khoảng 4 Mbit/s nhưng bị đếm thành 10 gói/giây vì gói bị cắt mảnh (mục 2). Người dùng quyết định.

"Giữ 10/30" là kết luận về độ dài cửa sổ, chưa phải về mô hình 10/30 nào. Trên dữ liệu nhà, `cu_v3_s44` (đang chạy trong C++) vẫn ít báo nhầm ngày khác nhất (2 đợt), nhưng bỏ lọt nhiều flood gói lớn ở bộ ngoài.

## 7. Giả thuyết, cần phiên thu mới để xác nhận

Không cặp nào đạt C1, nên không có cặp nào "đáng lẽ thắng". Điều duy nhất đáng kiểm lại: nhánh A dài hơn (30 giây) làm giảm báo nhầm UDP kiểu laptop_01. Cả val lẫn test đều chỉ có một thiết bị như vậy, và trên bộ ngoài báo giả UDP lại tăng (mục 2).

## 8. Hạn chế

- Ngày khác không có flood UDP; test chỉ có 1 lượt, nên C3 với UDP dựa trên một flood ghép với 20 nền.
- Ba seed dao động mạnh: 10/30 cho 10 / 19 / 12 đợt ở ngày khác, còn lệch của 30/60 theo từng seed là +1 / −6 / −4.
- Đa số nguồn báo nhầm nằm ở vài phiên của 3 laptop và 1 điện thoại; số đợt không phải là số nguồn độc lập.
- **Bộ ngoài chưa chấm hết 583 file**, danh sách giống nhau ở cả 6 lượt chạy, nên so sánh giữa hai mô hình vẫn công bằng nhưng báo giả có thể còn thiếu:
  - 18 file `cic22` (`sc_*`) là pcapng, chương trình không đọc được, nên chưa được chấm.
  - 12 file (11 `qos`, 1 `edge_wan` không dùng trong bảng chấm) có bản ghi hỏng ở giữa, chỉ chấm được phần đầu, từ 6% tới 98% dung lượng.
  - 22 file `qos` không có giây dự đoán nào vì phần đọc được ngắn hơn 30 giây (5 file trong số này thuộc nhóm 12 file hỏng).
- Bộ ngoài chỉ chạy một seed (42) cho mỗi cặp, nên lượt 1 không cho biết mức giảm báo giả quét có lặp lại ở seed khác không. Lượt 2, với 30/60 seed 43, thì không (mục 11).

## 9. Sửa công cụ sau khi đã chọn cặp

- `cham/tieu_chi.py`: thêm bảng `_cuoi_flood.csv` (chỉ in ra). Bảng tiêu chí trước và sau khi sửa trùng từng byte (`ket_qua/tieu_chi_truoc_sua/` và `ket_qua/tieu_chi/`).
- `cham/ngoai/cham_ngoai.py`: từ chối chấm thư mục chưa chạy đủ 583/583 file.
- Chặn 4 được điền sau, bằng `tieu_chi.py` không sửa gì thêm (`ket_qua/tieu_chi_co_ngoai/`); mọi dòng khác của bảng tiêu chí giữ nguyên. Số flood, quét lab và báo giả của cả 6 lượt chạy đã đếm lại từ đầu ra thô của C++ bằng mã riêng: trùng hết.
- Không đổi ngưỡng hay luật nào. Số báo nhầm và số lượt bắt được của 10/30 và 30/60 (6 mô hình, test và ngày khác, float32 và int8, hai sàn) đã đếm lại bằng `detector.cpp` thật: trùng cả 48 trường hợp.

## 10. Bỏ `laptop_03` (IP .78) khỏi dữ liệu

**Lý do và thời điểm.** Theo người điều phối: `laptop_03` là máy thu dữ liệu, người dùng yêu cầu bỏ nó khỏi train và test **trước khi thấy số test hay ngày khác**. Người chấm chỉ ghi lại, không tự kiểm chứng được thời điểm này.

**Lượt 2 yếu hơn lượt 1 về mặt bằng chứng:**
- Test và ngày khác đã được mở một lần ở lượt 1.
- Tác dụng của việc bỏ `laptop_03` lên 12 mô hình cũ đã biết trước khi có kết quả lượt 2 (bảng dưới).
- Ngưỡng và luật chọn giữ nguyên như `KE_HOACH.md`. Nhưng ngưỡng ≤ 7 của C1 được đặt khi còn `laptop_03`; bỏ máy này bớt khoảng 2 đợt mỗi mô hình, nên cùng ngưỡng đó dễ đạt hơn.

**Phần bị bỏ:** 5.085 giây val (5,5%), 7.371 giây test (7,7%), 78.341 giây ngày khác (6,9%), 12.839 giây train (6,2%). `laptop_03` không có giây tấn công nào, nên số lượt tấn công vẫn là 7 ở val, 3 + 5 ở test, 30 + 44 ở ngày khác.

### 12 mô hình của lượt 1, chấm lại không có `laptop_03` (chỉ mô tả)

Các mô hình này vẫn đã học từ `laptop_03`, nên đây không phải là dự báo cho lượt 2.

- **Val và test:** số đợt báo nhầm không đổi ở mọi mô hình. Luật chọn vẫn cho 30/60 seed 42 (tổng 103 / 64 / 40 / 43).
- **Tấn công:** số lượt bắt được và độ trễ không đổi.
- **Ngày khác:** bớt 1–4 đợt mỗi mô hình. Sàn 10 / sàn 20:

| Mô hình | float32, lượt 1 | float32, bỏ `laptop_03` | int8, lượt 1 | int8, bỏ `laptop_03` |
|---|---|---|---|---|
| 10/30 s42 | 10 / 5 | 8 / 3 | 4 / 3 | 2 / 1 |
| 10/30 s43 | 19 / 7 | 16 / 4 | 15 / 7 | 12 / 4 |
| 10/30 s44 | 12 / 4 | 10 / 2 | 10 / 4 | 8 / 2 |
| 30/30 s42 | 11 / 5 | 9 / 3 | 8 / 5 | 6 / 3 |
| 30/30 s43 | 13 / 5 | 11 / 3 | 9 / 4 | 8 / 3 |
| 30/30 s44 | 12 / 5 | 10 / 3 | 6 / 3 | 4 / 1 |
| **30/60 s42** | 11 / 5 | **9 / 3** | 9 / 5 | **7 / 3** |
| 30/60 s43 | 13 / 5 | 11 / 3 | 9 / 5 | 7 / 3 |
| 30/60 s44 | 8 / 4 | 6 / 2 | 5 / 2 | 4 / 1 |
| 60/60 s42 | 14 / 7 | 11 / 4 | 9 / 5 | 7 / 3 |
| 60/60 s43 | 14 / 5 | 12 / 3 | 13 / 7 | 11 / 5 |
| 60/60 s44 | 17 / 6 | 13 / 3 | 14 / 5 | 12 / 3 |
| `cu_A_s44` | 14 / 6 | 11 / 3 | | |
| `cu_v3_s44` | 2 / 2 | 1 / 1 | | |

Bảng tiêu chí của 30/60 seed 42, chỉ những dòng thay đổi:

| | Nội dung | Lượt 1 | Bỏ `laptop_03` | Ngưỡng | |
|---|---|---|---|---|---|
| C1 | Báo nhầm ngày khác, sàn 10, seed được chọn | 11 | 9 | ≤ 7 | vẫn KHÔNG ĐẠT |
| C1 | Từng seed | 11 / 13 / 8 | 9 / 11 / 6 | mỗi seed ≤ 10 | vẫn KHÔNG ĐẠT |
| C1 | Trung bình giảm so với 10/30 | 3,0 | 2,7 | ≥ 5 | vẫn KHÔNG ĐẠT |
| Chặn 3 | Báo nhầm ngày khác, sàn 20 | 5 (≤ 5) | 3 (≤ 3) | 10/30 cùng seed | vẫn ĐẠT |
| Chặn 5 | int8: báo nhầm ngày khác, sàn 10 | 9 | 7 | ≤ 7 | KHÔNG ĐẠT thành ĐẠT |

`laptop_03` bị báo nhầm gần như bằng nhau ở mọi cặp, nên bỏ nó không làm cửa sổ dài hơn 10/30 nhiều hơn trước.

### Lưu ý khi đọc lượt 2

- **Flood ghép không so thẳng được với lượt 1.** Ở lượt 1, 3/20 nền trước flood và 2/20 nền sau flood là `laptop_03`; lượt 2 chọn lại 20 nền khác.
- **Khi chạy thật**, chương trình C++ vẫn thấy lưu lượng của `laptop_03` nếu máy này còn trong mạng. Mô hình lượt 2 chưa từng học máy này, và các số ở đây không cho biết nó bị báo nhầm bao nhiêu.

### Công cụ

Thêm `--loai-tb laptop_03` cho `chon_cap.py`, `tieu_chi.py`, `cham_nha.py`, `so_cap.py`; mặc định không bỏ gì. Đã kiểm tra:
- Không dùng tùy chọn: tám bảng kết quả của lượt 1 ra lại trùng từng byte (`cham/ket_qua/hoi_quy/`).
- Có dùng: số báo nhầm trùng với cách đếm khác (lấy danh sách báo nhầm lượt 1 rồi xóa dòng `laptop_03`) ở cả 768 tổ hợp.
- Thư mục giả của lượt 2 (`cham/kiem_tra/thu_loc78/`, là dự đoán lượt 1 đã bỏ `laptop_03`, **không phải kết quả lượt 2**) chạy trọn từ bước chọn tới bảng tiêu chí và cho đúng các số ở trên.

## 11. Lượt 2: train lại 12 mô hình không có `laptop_03`

**Kết luận: 30/60 seed 43 trượt C1 và chặn 4, nên giữ 10/30.** Bằng chứng của lượt 2 yếu hơn lượt 1, lý do ở mục 10. Mọi ngưỡng giữ nguyên như `KE_HOACH.md`.

- **Được:** 30/60 có ít báo nhầm UDP nhất trên val và test (tổng 3 seed), và ít hơn 10/30 ở cả 3 seed. Mọi mô hình bắt đủ tấn công ở cả hai sàn.
- **Không được:** ở ngày khác, 30/60 không giảm báo nhầm so với 10/30 (trung bình 11,3 so với 11,0 đợt).
- **Trên bộ ngoài, 30/60 kém 10/30:** mất 2 đợt tấn công ở bộ lạ, mất 9 đợt quét lab, và báo giả quét nhiều hơn.
- **Seed được chọn không đại diện cho cặp:** seed 43 chỉ có 6 đợt ở ngày khác, hai seed kia đều 14.

### Chọn bằng val (sàn 10, float32, 87.127 giây)

| Cặp | Seed 42 / 43 / 44 | Tổng | So với 10/30 | Thấp hơn ở cả 3 seed | Seed có `best_val` cao nhất |
|---|---|---|---|---|---|
| 10/30 | 18 / 77 / 33 | 128 | | | 42 |
| 30/30 | 22 / 49 / 28 | 99 | −23% | không | 44 |
| **30/60** | 8 / 10 / 15 | **33** | −74% | có | **43** |
| 60/60 | 18 / 19 / 16 | 53 | −59% | không | 44 |

Mọi mô hình bắt đủ 7/7. Chỉ 30/60 đủ điều kiện.

`w10_30_s43` yếu bất thường: epoch tốt nhất là 5, chạy 10 epoch rồi dừng, `best_val` 0,9575 (11 mô hình kia từ 0,9776 trở lên). Nó làm tổng của 10/30 cao lên, nhưng không quyết định lựa chọn: chỉ tính seed 42 và 44 thì 30/60 vẫn thấp hơn 10/30 55%.

### Bảng tiêu chí của 30/60 seed 43

| | Nội dung | Kết quả | Ngưỡng | |
|---|---|---|---|---|
| C1 | Báo nhầm ngày khác, sàn 10, seed được chọn | 6 | ≤ 7 | ĐẠT |
| **C1** | Như trên, từng seed 42/43/44 | 14 / 6 / 14 | mỗi seed ≤ 10 | **KHÔNG ĐẠT** |
| **C1** | Trung bình 3 seed giảm so với 10/30 (12 / 11 / 10) | −0,3 | ≥ 5 | **KHÔNG ĐẠT** |
| C2 | Bắt tấn công, sàn 10 và 20: test flood, quét; ngày khác flood, quét | 3/3, 5/5, 30/30, 44/44 | đủ | ĐẠT |
| C3 | Trễ trung vị: flood test, quét test, quét ngày khác | 3 s, 13 s, 25 s | ≤ 5, ≤ 18, ≤ 31 s | ĐẠT |
| C3 | Flood ghép tốc độ gốc: SYN, ICMP, UDP | đều 2 s, bỏ lọt 0% | ≤ 5 s, ≤ 5% | ĐẠT |
| Chặn 1 | Báo nhầm test, sàn 10 | 6 | ≤ 61 (10/30 cùng seed: 56) | ĐẠT |
| Chặn 2 | Camera + gateway: test, ngày khác | 0, 0 | 0, 0 | ĐẠT |
| Chặn 3 | Báo nhầm ngày khác, sàn 20 | 3 | ≤ 4 (10/30 cùng seed) | ĐẠT |
| Chặn 4 | Ngoài, float32 sàn 10: flood TII để riêng (10/30 seed 42: 56/56) | 56/56 | ≥ 55/56 | ĐẠT |
| **Chặn 4** | Ngoài: đợt Gotham và Edge mà 10/30 bắt được, 30/60 mất | 2 | 0 | **KHÔNG ĐẠT** |
| **Chặn 4** | Ngoài: quét lab để riêng (10/30: 166/170) | 157/170 | ≥ 161 | **KHÔNG ĐẠT** |
| **Chặn 4** | Ngoài: tổng báo giả syn + icmp + scan (10/30: 17) | 33 | ≤ 27 | **KHÔNG ĐẠT** |
| Chặn 5 | int8: báo nhầm ngày khác, sàn 10 | 4 | ≤ 7 | ĐẠT |
| Chặn 5 | int8: bắt tấn công ở hai sàn; camera + gateway | đủ 82/82; 0, 0 | đủ; 0, 0 | ĐẠT |

Chặn 1 dễ đạt vì mốc cùng seed chính là `w10_30_s43` yếu. So với 10/30 seed 42 (14 đợt, tức ngưỡng 19) thì vẫn đạt.

### Bộ ngoài của lượt 2 (chặn 4)

Mốc là 10/30 seed 42 (seed có `best_val` cao nhất). Sàn 10, bỏ UDP, bảng "MỌI ĐỢT". Chỉ float32 quyết định; int8 để tham khảo, và cũng sẽ trượt đúng ba điều kiện đó nếu áp cùng cách tính.

| 10/30 s42 → 30/60 s43 | float32 | int8 |
|---|---|---|
| Flood TII để riêng | 56/56 → 56/56 | 56/56 → 56/56 |
| Gotham SYN | 5/6 → **4/6** | 5/6 → **4/6** |
| Gotham quét | 5/5 → **4/5** | 5/5 → **4/5** |
| Gotham ICMP; Edge | 2/3; 2/2, không đổi | 2/3; 2/2, không đổi |
| Quét lab để riêng | 166 → **157** /170 | 166 → **157** /170 |
| Báo giả quét | 17 → **32** | 10 → **24** |
| Báo giả SYN + ICMP | 0 → 1 | 0 → 0 |

- **Mức giảm báo giả quét của lượt 1 KHÔNG lặp lại.** Lượt 1 là 39 xuống 11 (float32); lượt 2 là 17 lên 32. Cả hai phía đều đổi nhiều giữa hai lượt, mà mỗi cặp chỉ chạy một seed mỗi lượt, nên chưa thể nói cặp nào ít báo giả quét hơn.
- **Hai đợt bị mất** là flood SYN `mirai-dos__ip-camera-museum-1` và quét `mirai-infection__ip-camera-street-1`. Lúc đó cả hai máy đang bị báo UDP, tức là có cảnh báo nhưng sai loại.
- **Quét lab:** 9 đợt 10/30 bắt được mà 30/60 mất, không có đợt nào ngược lại.
- **Báo giả quét của 30/60** tập trung ở hai thiết bị: 11 đợt trong một file `cic22` và 8 đợt trong một file `unsw16`.
- **Báo giả UDP, chỉ ghi lại:** 556 → 650 (float32), 521 → 630 (int8), 30/60 vẫn nhiều hơn như ở lượt 1.
- **File không chấm được:** cùng 30 file như lượt 1 (18 pcapng, 12 hỏng giữa chừng), nên các giới hạn ở mục 8 vẫn áp dụng.
- **Chưa có int8 sàn 20:** lượt chạy `w30_60_s43_int8_loc78_ng20` bị dừng lúc 15:59, chưa rõ nguyên nhân, và đang được chạy nốt. Phần này chỉ để tham khảo.

Phần này điền từ `cham/ngoai/score/*_loc78.json` và `cham/ket_qua/ngoai_loc78.log`; không chạy lại `tieu_chi.py`, nên `tieu_chi.csv` của lượt 2 vẫn ghi chặn 4 là CHƯA CÓ. Số flood, quét lab và báo giả đã đếm lại từ đầu ra C++ thô: khớp ở cả 4 lượt chạy.

### Mọi mô hình, float32, seed 42 / 43 / 44

| Cặp | Test, sàn 10 | Test, sàn 20 | Ngày khác, sàn 10 | Ngày khác, sàn 20 |
|---|---|---|---|---|
| 10/30 | 14 / 56 / 26 | 5 / 31 / 13 | 12 / 11 / 10 | 3 / 4 / 2 |
| 30/30 | 16 / 32 / 25 | 11 / 18 / 19 | 10 / 16 / 9 | 3 / 3 / 2 |
| 30/60 | 2 / 6 / 6 | 0 / 2 / 2 | 14 / 6 / 14 | 4 / 3 / 3 |
| 60/60 | 7 / 7 / 7 | 2 / 2 / 2 | 12 / 11 / 12 | 3 / 5 / 4 |

Theo lớp, cộng 3 seed. Không có đợt ICMP nào; test không có đợt SYN, ngày khác không có đợt UDP.

| Cặp | Test: UDP / quét, sàn 10 | sàn 20 | Ngày khác: SYN / quét, sàn 10 | sàn 20 |
|---|---|---|---|---|
| 10/30 | 93 / 3 | 46 / 3 | 30 / 3 | 6 / 3 |
| 30/30 | 57 / 16 | 32 / 16 | 32 / 3 | 5 / 3 |
| 30/60 | 14 / 0 | 4 / 0 | 31 / 3 | 7 / 3 |
| 60/60 | 21 / 0 | 6 / 0 | 31 / 4 | 8 / 4 |

Thiết bị gây báo nhầm, cộng 3 seed, sàn 10 / sàn 20:

| Tập | Thiết bị, lớp | 10/30 | 30/30 | 30/60 | 60/60 |
|---|---|---|---|---|---|
| Test | laptop_01, UDP (một phiên R4) | 93/46 | 57/32 | 14/4 | 21/6 |
| Test | unknown_807655, quét (R6 telnet) | 3/3 | 16/16 | 0/0 | 0/0 |
| Ngày khác | laptop_02, SYN (S6_peak_rep3) | 12/0 | 11/0 | 12/0 | 10/0 |
| Ngày khác | laptop_01, SYN (R2, S7_churn) | 11/6 | 11/5 | 11/6 | 14/8 |
| Ngày khác | phone_03, SYN (A2, CL3, S6_rep2) | 7/0 | 9/0 | 7/0 | 7/0 |
| Ngày khác | phone_01, quét (S4_wfh_rep1) | 3/3 | 3/3 | 3/3 | 3/3 |
| Ngày khác | thiết bị khác | 0/0 | 1/0 | 1/1 | 1/1 |

SYN ở ngày khác gần như bằng nhau ở mọi cặp, giống lượt 1.

### So với lượt 1: bỏ `laptop_03` khỏi train có làm giảm báo nhầm không

**Không thấy tác dụng rõ.** Bảng chấm hai lượt trên cùng các giây, đều không có `laptop_03`; sàn 10, float32, tổng 3 seed, trong ngoặc là lệch của seed 42 / 43 / 44.

| Cặp | Val | Test | Ngày khác |
|---|---|---|---|
| 10/30 | 103 → 128 (−4 / +36 / −7) | 103 → 96 (−8 / +20 / −19) | 34 → 33 (+4 / −5 / 0) |
| 30/30 | 64 → 99 (+6 / +30 / −1) | 37 → 73 (+7 / +20 / +9) | 30 → 35 (+1 / +5 / −1) |
| 30/60 | 40 → 33 (−1 / −5 / −1) | 26 → 14 (−5 / −2 / −5) | 26 → 34 (+5 / −5 / +8) |
| 60/60 | 43 → 53 (+4 / +3 / +3) | 25 → 21 (0 / −3 / −1) | 36 → 35 (+1 / −1 / −1) |

- **Ba trong bốn cặp tăng ở tập này, giảm ở tập khác.** 30/60 giảm UDP trên val và test nhưng tăng SYN ở ngày khác. Chỉ 30/30 xấu đi ở cả ba tập, phần lớn do seed 43.
- **Dao động giữa các seed lớn hơn đa số mức lệch trung bình.** Khoảng cách giữa seed cao nhất và thấp nhất, lượt 1 rồi lượt 2: 10/30 là 23 và 42 trên test, 19 và 59 trên val; 30/60 là 5 và 8 ở ngày khác.
- **Mức tăng của 10/30 trên val hoàn toàn do seed 43.** Bỏ seed này, 10/30 giảm: val 62 → 51, test 67 → 40; ngày khác tăng 18 → 22.
- Cùng số seed không có nghĩa là hai lần train giống nhau, vì dữ liệu train đã đổi. Lệch từng seed ở trên chỉ để thấy độ dao động.
- **C1 của 30/60 đổi vì nhiễu seed:** ở lượt 1 (bỏ `laptop_03` khi chấm) ba seed là 9 / 11 / 6, lượt 2 là 14 / 6 / 14. Cả hai lượt đều trượt.

### Kiểm tra

- Không file dự đoán nào của lượt 2 còn chứa `laptop_03`.
- Số báo nhầm của 12 mô hình (val, test, ngày khác, float32 và int8, hai sàn) đếm lại bằng `detector.cpp` thật: trùng cả 144 trường hợp.
- Kết quả: `cham/ket_qua/tieu_chi_loc78_bo_laptop_03/` và `cham/ket_qua/hai_luot_bo_laptop_03/`, kèm file `.log` cùng tên.
