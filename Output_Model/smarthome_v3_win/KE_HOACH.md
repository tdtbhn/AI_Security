# Kế hoạch thử cửa sổ dài hơn (24/12/2026, viết trước khi có bất kỳ kết quả nào)

Ký hiệu `a/b` là độ dài nhánh A (pcap) / nhánh B (conntrack), tính bằng giây. "Ngày khác" là tập `old`. `V3` = `Data/After_Process/smarthome_v3`, `WIN` = `Data/After_Process/smarthome_v3_win`.

## 0. Quy định cho cả nhóm

- Mọi việc làm trong `WIN`. **Không sửa gì trong `Code/`, không ghi vào `smarthome_v3` hay `smarthome_v3_aug`.** Người dùng có thể train lại `train_model.ipynb` bất cứ lúc nào, và notebook đó ghi vào `smarthome_v3/models_aug`.
- Không trộn dữ liệu ngoài vào train. Không đổi tốc độ flood; bước làm chậm có sẵn của v3 giữ nguyên. Khi chấm dữ liệu ngoài, bỏ UDP.
- Code của lượt thử là notebook có tham số. Code cuối cùng: mọi thứ nằm trong notebook, không có file `.py` phụ, không code thừa, không log rác.
- `/data` chỉ đọc. Không đọc, in hay chép nội dung `brute_force/ssh/credentials/` và `sampled_wordlists/` trong `/data/03.Brute_Force_vs_Recon`.
- Không commit, push, cài gói, gọi dịch vụ ngoài, hay tạo thêm agent. Chỉ dừng tiến trình do chính mình chạy; `ipykernel` và `tshark` không phải của nhóm. Không dùng `rm -rf`.
- Tài nguyên cả nhóm: dưới 22 GB RAM và 60 luồng. Python: `/home/ubuntu/thangdh/python_env/bin/python`.

## 1. Các cặp cửa sổ

| Cặp | Khác cặp trên ở | Dilation A | Dilation B | Vùng nhìn A/B | Tham số | int8 (KB) |
|---|---|---|---|---|---|---|
| **10/30** (gốc) | | 1,2,4 | 1,2,4,8 | 15/31 | 21.797 | 71 |
| **30/30** | A | 1,2,4,8 | 1,2,4,8 | 31/31 | 24.965 | 80 |
| **30/60** | B | 1,2,4,8 | 1,2,4,8,16 | 31/63 | 28.133 | 89 |
| **60/60** | A | 1,2,4,8,16 | 1,2,4,8,16 | 63/63 | 31.301 | 97 |

Mỗi bậc chỉ đổi một nhánh, nên biết được nhánh nào có tác dụng. Mỗi cặp train 3 seed 42, 43, 44, tổng cộng 12 lần.

**Số đo làm căn cứ** (dự đoán có sẵn của `augA_s42/43/44`, 69 đợt báo nhầm SYN):

- Báo nhầm SYN rất ngắn: trung vị 5 giây, dài nhất 12 giây. Flood SYN và ICMP thật có gói ở 100% số giây và kéo dài ít nhất 282 giây.
- Tỉ lệ báo nhầm SYN mà cửa sổ còn thấy từ 3 giây hoạt động (giây có từ 3 SYN) **cũ hơn** đợt đang chạy, tức dấu hiệu "thử đi thử lại":

| Cửa sổ A | 10 s | 20 s | 30 s | 60 s |
|---|---|---|---|---|
| Tỉ lệ | 1% | 22% | 33% | 72% |

  Vì vậy thử A = 30 và 60, bỏ 20. Dấu hiệu này không sạch: 8/21 flood SYN thật cũng có ít nhất 1 giây hoạt động cũ trong 20 giây trước đó.
- Báo nhầm UDP đến từ một nguồn: `laptop_01` gửi UDP một chiều khoảng 20 gói/giây, 58 đợt dài từ 20 giây, thường 51–58 giây, dài nhất 62 giây. Cửa sổ 30 giây bị lấp đầy nên trông y như flood. Flood UDP thật dài ít nhất 1.032 giây. Vì vậy thử B = 60, bỏ 45.
- Không thử 90 và 120: các đợt trên không dài quá 62 giây, và nếu không đệm thì mất thêm lượt tấn công (mục 2).

**Giới hạn biết trước.** Ở giây thứ 3, một đợt SYN ngắn và một flood vừa bắt đầu trông giống nhau dù cửa sổ dài bao nhiêu. Cửa sổ dài chỉ giúp khi đợt đó lặp lại. Với UDP, cửa sổ 60 giây có thể làm flood chậm bị báo muộn tới khoảng 60 giây. Vì vậy phải đo độ trễ ở mục 6.

**Giữ nguyên:** `WINDOW = 10` trong `data_processing.ipynb` (và `kWindow` trong `flow_window.h`) là phép thử luồng một chiều, `MEMORY = 60` là bộ nhớ LAN. Cả hai không liên quan tới độ dài cửa sổ của mô hình.

## 2. Đầu phiên: đệm số 0

- C++ hiện **chờ, không đệm**: `detector.cpp:50-52` bỏ qua thiết bị khi `filled < L_`, với `L_ = max(T, T_ct)` (dòng 13). Mất một giây thì đếm lại từ đầu.
- Nếu giữ cách chờ đó, cửa sổ dài làm mất lượt tấn công trước cả khi mô hình được hỏi. Số lượt có từ 3 dự đoán (bên đánh giá đo):

| `L` | 30 | 45 | 60 | 90 | 120 |
|---|---|---|---|---|---|
| Quét ngày khác | 44 | 40 | 39 | 38 | 35 |
| Quét test | 5 | 5 | 5 | 4 | 3 |
| Flood TII để riêng | 56 | | 54 | 48 | 46 |

- **Quyết định:** mọi cặp bắt đầu dự đoán khi thiết bị có đủ `MIN_HIST = 30` giây liên tiếp. Phần cửa sổ trước đầu đoạn điền 0. Nhờ vậy mọi cặp có đúng cùng các giây, không mất lượt nào, và cặp 10/30, 30/30 không bị ảnh hưởng.
- Đệm không tạo đường tắt cho flood: ở `L = 60`, các cửa sổ train có đệm gồm 3.676 Normal và 177 scan, không có flood nào (2% tập train).
- Đệm cần sửa C++ (mục 3.5). 30/30 không cần sửa gì.
- Bên đánh giá vẫn phải báo thêm kết quả **không đệm** (bỏ các hàng có `hist < L`) để phần mất ở đầu phiên không bị giấu.

## 3. Việc của người viết code

Bốn sản phẩm: `giay_win.ipynb`, `train_win.ipynb`, `cpp/`, và lượt chạy thử `THU=50` không lỗi.

### 3.1 `giay_win.ipynb`: hàng và đặc trưng theo giây (thay `feature_extraction.ipynb` ô 7, 9, 17, 24)

Không cắt cửa sổ ra đĩa. Lưu đặc trưng từng giây rồi gom khi cần, nên cả 4 cặp dùng chung một thư mục `WIN/features/`.

Đọc `V3/features/{features_device_second.parquet, windows_meta.parquet, windows.npz, splits.npz}`. Giữ nguyên thứ tự hàng của parquet. Đoạn mới bắt đầu khi `unit` đổi, `device_id` đổi, hoặc `sec` không tăng đúng 1.

| File ghi ra | Nội dung |
|---|---|
| `giay.npz` | `A` (n+1, 20), `B` (n+1, 7) float32, **hàng cuối toàn 0** dùng để đệm; `dau` (n) int32: hàng đầu của đoạn; `hang` (N) int32: hàng giây cuối của từng cửa sổ; `feature_names`, `ct_feature_names`, `classes` |
| `windows_meta.parquet` | N hàng: **1.415.014 hàng của v3 theo đúng thứ tự cũ, rồi 119.668 hàng nhàn rỗi mà v3 đã bỏ**. Cột như v3, thêm `hist` (số giây liên tiếp tính tới hàng đó). `weight = 1` cho mọi hàng |
| `windows.npz` | chỉ `y` (N) int8, `classes` |
| `splits.npz` | `holdout__train`, `holdout__val`: **y nguyên của v3**. `holdout__test`, `old__idx`: của v3 cộng các hàng thêm (IDLE_KEEP = 1). `val_day_du`: `holdout__val` cộng các hàng thêm |

Hàng thêm = giây có `hist >= 30`, nhãn khác `ignore`, chưa có trong v3. Tập của nó tra theo `(unit, main)` từ `splits.npz` của v3; **không chia lại**. Vì hàng của v3 đứng trước nên mọi `idx` cũ vẫn đúng.

Kiểm tra trong notebook (dừng nếu sai): gom 10/30 từ `giay.npz` trùng từng bit `X`, `X_ct` của v3 ở mọi hàng cũ (đã thử trên mẫu: trùng); N = 1.534.682; `old__idx` có 1.139.841 hàng; mỗi `(unit, main)` thuộc đúng một tập.

### 3.2 `train_win.ipynb`: bản sao `train_model.ipynb` cộng phần chuyển int8 của `quantize_model.ipynb`

Tham số lấy từ biến môi trường: `CUA_SO` (`10/30`), `SEED`, `LUONG` (14), `THU` (0 = đủ; 50 = lấy 1/50 dữ liệu và 2 epoch), `MO_HINH` (đường dẫn `.keras`; nếu có thì bỏ qua train và int8, chỉ dự đoán).

**Nguyên tắc so công bằng: tăng cường luôn làm trên cửa sổ 60/60, rồi mới cắt lấy `T` và `T_CT` giây cuối.** Nhờ vậy, cùng seed thì mọi cặp học từ cùng một dữ liệu. Các hằng số dưới đây giữ cho cặp 10/30 có đúng phân bố như notebook hiện tại.

| Ô gốc | Sửa |
|---|---|
| 1 | `L = 60` (gom), `A_REF, B_REF = 10, 30`, `P_ONSET_LATE = 0.2`, `SEED_VAL = 43`, `SEED_CALIB = 42`. Số luồng = `LUONG`, inter-op 2. Đường dẫn `FEAT`, `OUT` trong `WIN`. Bỏ `RUN_ALL_SPLITS`, `SPLIT_EPOCHS` |
| 3 | Đọc `WIN/features`. Thêm hàm gom bên dưới, thay cho mọi `X[idx]`, `X_ct[idx]` |
| 5, `stream_windows` | trung bình trên `Xb[idx][:, -B_REF:, ...]` |
| 5, `augment`, `rate` | `Xa[:, -A_REF:, count_cols[0]]` và `Xb[:, -B_REF:, CT_ONEWAY]` |
| 5, `augment`, khối `p_onset` (dòng 127–129) | xem code dưới |
| 6, `add_payload`, `most` | `flood[:, -A_REF:].max(1, keepdims=True)` |
| 6, `add_upload`, `start` (dòng 120) | xem code dưới |
| 7 | chỉ giữ `with_upload`, dùng `gom`; bỏ hình |
| 9 | `tcn_branch(a, gian(T), "A")`, `tcn_branch(b, gian(T_CT), "B")`; `Input((T, 20))`, `Input((T_CT, 7))`, **giữ tên `pcap` và `conntrack`** |
| 11 | `val_set` dùng `SEED_VAL` **cố định**, không phải `SEED + 1`. `save_calib` dùng `SEED_CALIB`, và `active` tính trên 10/30 giây cuối để mọi cặp hiệu chỉnh trên cùng các cửa sổ. Cắt `[:, -T:]`, `[:, -T_CT:]` ngay sau tăng cường |
| 13–17 | thay bằng lưu mô hình, chuyển TFLite, dự đoán, đo đầu flood (3.3, 3.4) |

```python
def gom(idx, bang):                       # bang = A hoặc B của giay.npz -> (n, 60, số đặc trưng)
    r = hang[idx]; j = r[:, None] + np.arange(-L + 1, 1)
    return bang[np.where(j >= dau[r][:, None], j, len(bang) - 1)]

def gian(T):                              # dilation nhỏ nhất đủ phủ T giây, kernel 3
    d = [1]
    while 1 + 2 * sum(d) < T: d.append(2 * d[-1])
    return d

# khối onset: 40% bắt đầu 2-29 giây trước như hiện nay, thêm 20% bắt đầu 30-59 giây trước (cặp 10/30 và 30/30 không thấy phần này)
u = rng.random(n); o = np.where(u < p_onset + P_ONSET_LATE)[0]
age = np.where(u[o] < p_onset, rng.integers(ONSET_MIN, B_REF, len(o)), rng.integers(B_REF, L, len(o)))

# add_upload, khi pps không cho trước: 50% kéo dài 2-10 giây như hiện nay, 25% kéo dài 11-59 giây, 25% suốt cửa sổ
u = rng.random(n)
start = T - np.where(u < 0.5, rng.integers(2, A_REF + 1, n), np.where(u < 0.75, rng.integers(A_REF + 1, T, n), T))     # T ở đây = Xa.shape[1] = 60
```

Giữ như cũ cho mọi cặp: 32 kênh, batch 256, LR 3e-4, tối đa 40 epoch, `PATIENCE = 5`, trọng số lớp căn bậc hai, chọn epoch theo macro-F1 của val, μ và σ tính trên bản tăng cường đầu tiên (đã cắt). `SILENT_SCAN = False`.

Bộ nhớ: gom sẵn cửa sổ Normal 60/60 của tập train một lần (1,0 GB) và dùng lại mỗi epoch. Dự đoán theo lô 50.000 hàng.

### 3.3 File kết quả của mỗi lần train, trong `WIN/`

Tên `w<T>_<T_CT>_s<seed>`, ví dụ `w30_60_s43`: `.keras`, `_float32.tflite`, `_int8.tflite`, `.csv` (một dòng mỗi epoch, ghi ngay sau từng epoch để theo dõi được), `_dau_flood.csv`, và `.npz` gồm:

| Khóa | Nội dung |
|---|---|
| `idx`, `prob`, `prob_int8`, `sec` | tập test: chỉ số hàng trong `WIN/features/windows_meta.parquet`, xác suất (n, 5) float32, và `sec` của hàng đó |
| `old_idx`, `old_prob`, `old_prob_int8`, `old_sec` | tập ngày khác |
| `val_idx`, `val_prob`, `val_prob_int8`, `val_sec` | `val_day_du` |
| `best_epoch`, `best_val` | số thực |

Căn hàng theo `(session_id, device_id, sec)`. `cham/cham_nha.py` nhận các file này với hậu tố `@../features`.

### 3.4 Đo độ trễ lúc flood bắt đầu (`_dau_flood.csv`)

Test chỉ có 3 lượt flood có đoạn bắt đầu thật, còn ngày khác thì ghi hình lúc flood đã chạy, nên phải ghép. Với mỗi lượt flood của test và ngày khác (33 lượt): lấy 60 giây flood liên tiếp từ `t_att >= 60`, đặt sau 59 giây Normal của test. Dùng 20 đoạn Normal có `hist >= 60`, chọn với seed 0, giống nhau cho mọi mô hình. Tốc độ gốc và chậm 4 lần (`slow_down`). Dự đoán 60 giây flood, cảnh báo khi 3 giây liên tiếp khác normal. Cột: `session_id, device_id, lop, k, nen, tre` (`tre` trống = không báo trong 60 giây).

### 3.5 `cpp/`: bản sao C++ có đệm

Độ dài cửa sổ **không** viết cứng: `model.cpp:109-112` đọc `T`, `T_ct` từ kích thước đầu vào, bộ đệm trong `detector.cpp` cấp theo `L_`. Chỉ phần đệm cần 3 chỗ sửa:

1. `Incl/detector.h`, sau `kRateSeconds`: `static constexpr int kWarmupSeconds = 30;  // MIN_HIST khi cắt cửa sổ`
2. `src/detector.cpp`, ngay sau `h.filled = 0;` (dòng 40): `std::fill` hai bộ đệm `h.pcap`, `h.ct` về `0.f`
3. `src/detector.cpp` dòng 51: `if (h.filled < std::min(L_, kWarmupSeconds))`

Bản nháp đã build và thử: `/tmp/claude-1000/s/937364128800/scratchpad/plan/cpp` (`src/main.cpp` là `ext/main_ext.cpp`; `build.sh` dùng lại thư viện đã build trong `Code/C++/build`, chỉ đọc). Chép sang `WIN/cpp`, đổi đường dẫn trong `build.sh`, build ra `WIN/cpp/ig_win`. Đã kiểm trên bản nháp:
- mô hình 10/30 `augA_s44` cho đầu ra trùng từng byte với `ext/bin/ig` trên 7 file pcap;
- một mô hình 60/60 dự đoán đúng cùng các (giây, thiết bị) như 10/30 trên 3 file có in từng giây.

Chi phí trên router cho mỗi thiết bị: lịch sử 3,2 KB (`L = 30`) hoặc 6,5 KB (`L = 60`). Thời gian một cửa sổ int8, 1 luồng, đo trên máy này bằng Python: 73 µs (10/30), 123 (30/30), 200 (30/60), 278 (60/60). Tốc độ thật trên router chưa đo; chỉ dùng để so tương đối.

## 4. Việc của người chạy, đúng thứ tự

```bash
cd WIN; J=/home/ubuntu/thangdh/python_env/bin/jupyter; mkdir -p log
chay() { CUA_SO=$1 SEED=$2 LUONG=${LUONG:-14} THU=${THU:-0} $J nbconvert --to notebook --execute train_win.ipynb --ExecutePreprocessor.timeout=-1 --output-dir log --output w${1/\//_}_s$2.ipynb > log/w${1/\//_}_s$2.log 2>&1; }
```

1. `giay_win.ipynb`. Mọi kiểm tra phải qua.
2. Chạy thử `THU=50` cho cả 4 cặp, ghi vào `WIN/thu/` để không lẫn với kết quả thật.
3. Kiểm đường dự đoán: chạy với `MO_HINH` = `smarthome_v3_aug/augA_s44.keras`. Trên các hàng của v3, xác suất phải khớp `augA_s44.npz` (lệch dưới 1e-3). Chạy thêm v3 seed 44 (`V3/models_cnn_lstm/tcn_holdout_s44.keras`) để làm mốc. Ghi `cu_A_s44.npz`, `cu_v3_s44.npz`.
4. Train thật, **4 tiến trình x 14 luồng**. Mỗi đợt là một seed với đủ 4 cặp, để không có bốn lần 60/60 cùng lúc: `for s in 42 43 44; do for c in 10/30 30/30 30/60 60/60; do chay $c $s & done; wait; done`. Trong đợt đầu, đo tổng RSS: nếu quá 21 GB thì chạy 3 tiến trình.
5. Mở khóa bước 5 chỉ sau khi bên đánh giá đã chọn cặp bằng val (mục 6.1). Chạy C++ trên 583 file ngoài cho 10/30 và cặp được chọn, mỗi cặp lấy seed có `best_val` cao nhất: float32 sàn 10, int8 sàn 10, int8 sàn 20. Tổng 6 lượt, `SONG=50`, dùng `ig_win`.

Lỗi thì báo lại kèm log, không tự sửa code. Không xóa kết quả đã có.

**Ước lượng**

| | 10/30 | 30/30 | 30/60 | 60/60 |
|---|---|---|---|---|
| Mảng nếu cắt sẵn cả 1,53 triệu cửa sổ (GB, float32) | 2,5 | 5,0 | 6,3 | 9,9 |
| Mảng train + val đã cắt (GB) | 0,5 | 0,9 | 1,2 | 1,9 |
| RAM mỗi lần train (GB, ước lượng) | 4,4 | 4,8 | 5,1 | 5,8 |
| `fit` mỗi epoch, 14 luồng (giây, đo) | 21 | 28 | 43 | 49 |

- RAM: một đợt 4 cặp khoảng 20 GB. Cơ sở: tăng cường 60/60 cần khoảng 3,2 GB (đỉnh đo được 5,5 GB, trừ 2,3 GB của `windows.npz` nạp để đối chiếu), cộng TensorFlow 0,7 GB và mảng train, val. Chưa đo cả tiến trình thật.
- Thời gian train: khoảng 60–90 phút cho 12 lần, xấu nhất khoảng 2 giờ nếu chạy đủ 40 epoch. Cơ sở: 10/30 trước đây mất 33 giây mỗi epoch và dừng sau 19–25 epoch; tăng cường 60/60 thêm khoảng 3 giây mỗi epoch.
- C++ ngoài: khoảng 15 phút. Cơ sở: 8 mô hình trước đây mất 13 phút với 72 tiến trình.

## 5. Việc của người đánh giá

- Bộ chấm có sẵn trong `cham/`. Cần thêm: (a) tập `val` vào `TAP` và `DuDoan` (tiền tố `val_`); (b) biến `IG` cho `ngoai/chay.sh`, mặc định `$S/bin/ig`, đặt thành `WIN/cpp/ig_win`; (c) bản không đệm của mỗi file: bỏ hàng có `hist < max(T, T_CT)`.
- Luật cảnh báo là **luật C++**: 3 giây liên tiếp; sàn 10 và 20 gói/giây xét lúc bật; scan không xét sàn.
- Dùng float32 để so các cặp. int8 của seed được chọn phải qua cùng các điều kiện, vì đó là bản sẽ triển khai.
- **Bảng dùng cho từng tiêu chí:** bắt được và độ trễ lấy ở bảng "riêng" (lượt không thấy tính là bỏ lọt); báo nhầm lấy ở bảng "chung". Với bản có đệm, hai bảng phải giống nhau; nếu khác thì dừng và báo lỗi căn hàng. Bản không đệm chỉ xem bảng "riêng".
- Báo kéo dài sau khi flood dừng hiện ra dưới dạng báo nhầm ngay sau lượt đó. Kê riêng, vì cửa sổ dài dễ bị lỗi này.
- Kê riêng báo nhầm ở các giây có `hist` 30–59 (phần có đệm).

Mốc 10/30 đã có (float32, seed 42/43/44, đợt báo nhầm, trên hàng cũ của v3):

| | sàn 10 | sàn 20 | v3 seed 44, sàn 10 / 20 |
|---|---|---|---|
| Test | 35 / 35 / 15 | 15 / 28 / 8 | 11 / 6 |
| Ngày khác | 15 / 15 / 14 | 6 / 5 / 6 | 2 / 2 |

## 6. Tiêu chí, chốt trước khi xem kết quả

### 6.1 Chọn đúng một cặp dài, chỉ bằng val

1. Loại cặp nào không bắt đủ 7/7 lượt tấn công của val ở cả 3 seed.
2. Đếm tổng đợt báo nhầm trên val của 3 seed (sàn 10, float32). Cặp dài có tổng thấp nhất được chọn, **nếu** tổng đó thấp hơn 10/30 ít nhất 25% và thấp hơn ở cả 3 seed. Hai cặp chênh nhau dưới 10% thì lấy cặp ngắn hơn.
3. Nếu không cặp nào đạt mức đó, lấy **30/30**: nhắm vào nhánh gây báo nhầm SYN, không mất đầu phiên, không phải sửa C++.
4. Seed của mỗi cặp: `best_val` cao nhất. Các cặp dùng cùng một tập val nên điểm so được với nhau.

**Val không thấy được vấn đề SYN.** Trên val, báo nhầm của bản hiện tại gần như chỉ là UDP của `laptop_01` (85 trong 98 đợt), không có đợt SYN nào. Vì vậy phần SYN chỉ được kiểm ở bước 6.2, với đúng một cặp đã chọn. Hai cặp còn lại được báo số để tham khảo; nếu chúng tốt hơn thì đó là giả thuyết cần phiên thu mới để xác nhận, **không** được đổi lựa chọn.

### 6.2 Cặp được chọn phải đạt tất cả

| | Tiêu chí | Ngưỡng |
|---|---|---|
| **C1, chỉ số chính** | Báo nhầm ngày khác, sàn 10 | seed được chọn **≤ 7**; cả 3 seed ≤ 10; trung bình 3 seed giảm ít nhất 5 đợt so với 10/30 cùng đợt train |
| **C2, chỉ số chính** | Bắt tấn công, sàn 10 **và** 20 | seed được chọn: test 3/3 flood, 5/5 quét; ngày khác 30/30 và 44/44 |
| **C3, chỉ số chính** | Độ trễ, seed được chọn | flood test trung vị ≤ 5 giây (hiện 3); quét trung vị ≤ 18 giây ở test (hiện 13) và ≤ 31 ở ngày khác (hiện 25–26); flood ghép (3.4) tốc độ gốc: trung vị ≤ 5 giây và bỏ lọt trong 60 giây ≤ 5%, xét riêng từng lớp |
| Chặn 1 | Báo nhầm test, sàn 10 | không quá 10/30 cùng đợt cộng 5 |
| Chặn 2 | Camera + gateway bị báo nhầm | 0 ở test và ngày khác |
| Chặn 3 | Báo nhầm ngày khác, sàn 20 | không nhiều hơn 10/30 cùng đợt |
| Chặn 4 | Bộ ngoài, bảng "MỌI ĐỢT", bỏ UDP | flood TII để riêng ≥ 55/56; Gotham và Edge không mất đợt nào so với 10/30; quét lab để riêng không kém quá 5 đợt; tổng báo giả syn + icmp + scan không quá 10/30 cộng 10 |
| Chặn 5 | int8 của seed được chọn | đạt C1 (≤ 7), C2, chặn 2 |

Mọi chỉ số khác chỉ để mô tả. Với 3 seed, ngẫu nhiên cũng cho khoảng 25% số chỉ số lệch cùng dấu, nên không kết luận từ một chỉ số lẻ.

### 6.3 Khi nào giữ 10/30

- Không đạt một tiêu chí bất kỳ ở 6.2 thì **giữ 10/30**.
- Khi đó phương án rẻ nhất là 10/30 với `--min-pps 20`: ngày khác đã còn 5–6 đợt mà không mất lượt nào ở nhà. Cái giá là không báo flood dưới 20 gói/giây, nên người dùng quyết định.
- Cửa sổ dài chỉ đáng dùng nếu nó giảm được báo nhầm **ngay ở sàn 10**, tức không phải hy sinh flood chậm. Nếu nó chỉ tốt ở sàn 20 thì không hơn cách trên.
- Để tham khảo: 10/30 với luật 5 giây ở sàn 10 còn 9/7/8 đợt ở ngày khác, nhưng mất 2/74 lượt tấn công.

Người đánh giá ghi `KET_QUA.md`: cặp được chọn bằng val, bảng 6.2 với đạt hay không đạt, kết quả không đệm, và hạn chế.

## 7. Nếu cặp dài thắng: chỗ phải sửa trong `Code/` (chưa làm trong lượt này)

| File | Ô hoặc dòng |
|---|---|
| `feature_extraction.ipynb` | ô 1: `T`, `T_CT`, thêm `MIN_HIST = 30`. Ô 7: chọn `end` theo `hist >= MIN_HIST` thay cho `L`; cửa sổ gom có hàng 0 thay `sliding_window_view`; `t_att < T_CT - 1` tự đúng. Ô 9: `za`, `zb` theo cửa sổ mới, nên số hàng nhàn rỗi giữ lại sẽ đổi. Chữ ở ô 0, 6, 10, 12, 23 |
| `train_model.ipynb` | ô 1, 5, 6, 9, 11 như mục 3.2. Chữ và kích thước ở ô 0, 4, 5 (dòng 2), 6 (dòng 28), 16 |
| `quantize_model.ipynb` | code không đổi (đọc từ mô hình); chữ ở ô 16 |
| `evaluate_model.ipynb` | ô 5: chép lại các hàm đã sửa của `train_model`. Ô 16: trục hình `t_att <= 30`. `ONSET_SECONDS = 60` giữ nguyên |
| C++ | 3 chỗ ở mục 3.5 nếu `L > 30`. Chú thích `detector.h:3-4`, `model.h:29,31`, `main.cpp:7`, `pipeline.h:57`; `README.md:222-223, 274, 309`; thay file trong `Model/` |
| `Documents/Tien_xu_ly_du_lieu_v3.md` | dòng 16, 169, 174, 175, 218, 220, 296 |

## 8. Làm rõ thêm (24/12/2026, viết khi chưa có lần train thật nào)

1. Mục 6.1 bước 2: chỉ xét các cặp thỏa **mọi** điều kiện (đủ 7/7 lượt, giảm ít nhất 25%, thấp hơn ở cả 3 seed), rồi mới lấy tổng thấp nhất. Mức chênh 10% tính theo tổng thấp nhất đó.
2. Nếu không cặp nào đạt và 30/30 cũng bỏ lọt lượt tấn công trên val thì không chọn cặp nào, giữ 10/30.
3. int8 của seed được chọn chỉ cần đạt C1, C2 và chặn 2, như bảng 6.2. Kết quả int8 trên bộ ngoài được báo để tham khảo.
4. "10/30 cùng đợt" ở chặn 1 và 3 là 10/30 **cùng seed**; ở chặn 4 là seed tốt nhất theo val của 10/30.
5. C3 xét ở sàn 10; sàn 20 báo kèm.
6. Thêm phép đo cảnh báo kéo dài sau khi flood dừng, vì dữ liệu gần như không có giây bình thường được gắn nhãn ngay sau tấn công. **Chỉ để mô tả, không phải tiêu chí.** File `<tên>_cuoi_flood.csv`: với 33 lượt flood ở mục 3.4, lấy 60 giây flood rồi nối 90 giây Normal của test (20 đoạn, chọn với seed 0, giống nhau cho mọi mô hình), tốc độ gốc. Cột: `session_id, device_id, lop, nen, keo_dai` = số giây sau giây flood cuối cùng mà cảnh báo vẫn bật liên tục (0 = tắt ngay, tối đa 90).
7. `tre` trong `_dau_flood.csv` đếm từ 0 ở giây flood đầu tiên, giống `t_att`.
