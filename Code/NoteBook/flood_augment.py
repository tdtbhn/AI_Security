"""Biến đổi cửa sổ để tăng cường dữ liệu (train_model) và kiểm tra độ bền (evaluate_model).

Mọi phép biến đổi đều xuất phát từ cửa sổ ĐO THẬT, không tạo flood từ một con số trung bình:

- slow_down     làm chậm tấn công k lần
- add_replies   server trả lời một phần nhỏ gói flood, nên luồng mất cờ [UNREPLIED]
- splice_onset  flood vừa bắt đầu: phần đầu cửa sổ là traffic bình thường, vài giây cuối là flood
- add_stream    thiết bị vừa tấn công vừa stream ra ngoài: cộng bộ đếm của một cửa sổ stream thật
- scale_scan    quét mạng nhanh hoặc chậm hơn k lần
- (trong augment) tráo đặc trưng LAN của cửa sổ flood bằng của một cửa sổ Normal bất kỳ

Xa: nhánh pcap (n, 10, 20). Xb: nhánh conntrack (n, 30, 7), đúng thứ tự CT_FEATURES. Cả hai CHƯA chuẩn hóa.
"""
import numpy as np

from conntrack_features import MAX_REPLY_INV
from lan_features import LAN_FEATURES

COUNT_FEATURES = ["pkts_out", "bytes_out", "pkts_in", "syn_out", "icmp_echo_out", "udp_out"]  # đặc trưng đếm, nhánh A
LAN_COUNTS = ["lan_targets", "lan_refused", "lan_arp"]                                        # đặc trưng LAN là số đếm (log1p)
UNREP, FLOWS, TOP1, NEW, ONEWAY, OUT, RATIO = range(7)                                         # cột của nhánh B

RATE_MIN = 5          # gói/giây; không làm chậm xuống dưới mức này
RATE_MAX_DIV = 16     # làm chậm tối đa 16 lần
P_SLOW = 0.5          # xác suất mỗi cửa sổ tấn công bị làm chậm
P_REPLY = 0.4         # xác suất mỗi cửa sổ UDP có server trả lời
MAX_REPLY = 0.08      # tỉ lệ trả lời tối đa khi train (từ 10% trở lên không còn là "một chiều")
P_ONSET = 0.4         # xác suất mỗi cửa sổ tấn công được ghép thành "flood vừa bắt đầu"; train_model chỉnh được
ONSET_MIN = 2         # số giây flood ít nhất trong cửa sổ ghép
P_STREAM = 0.4        # xác suất mỗi cửa sổ tấn công có thêm stream
P_LAN = 0.5           # xác suất mỗi cửa sổ flood nhận đặc trưng LAN của một cửa sổ Normal khác. Flood và traffic LAN không liên quan
                      # nhau, nhưng trong dữ liệu chúng thu ở những ngày khác nhau nên mô hình có thể học vẹt "LAN im ắng = flood"
P_SCALE = 0.5         # xác suất mỗi cửa sổ quét được đổi tốc độ
SCAN_FASTER = 30      # nhanh hơn tối đa 30 lần (dữ liệu thật chỉ có quét chậm, 0,2-4 gói/giây)
SCAN_FLOOR = 5        # quét cổng: không làm chậm xuống dưới 5 đích khác nhau trong 60 giây
ARP_FLOOR = 12        # quét ping: không xuống dưới 12 IP, vì thiết bị bình thường cũng hỏi ARP tới 5-9 IP trong 60 giây
SCAN = 4              # chỉ số lớp quét mạng; các lớp 1, 2, 3 là flood
STREAM_PPS = 20       # một cửa sổ là "đang stream" nếu trung bình gói UDP ra mỗi giây từ mức này


def _counts(Xb):
    """Đổi đặc trưng nhánh B về bộ đếm: [unrep, flows, top1, new, oneway, out, in]."""
    c = np.expm1(Xb.astype("float64"))
    c[..., TOP1] = Xb[..., TOP1] * c[..., UNREP]
    c[..., RATIO] = Xb[..., RATIO] * np.maximum(c[..., OUT], 1)
    return c


def _features(c):
    f = np.log1p(c)
    f[..., TOP1] = c[..., TOP1] / np.maximum(c[..., UNREP], 1)
    f[..., RATIO] = np.minimum(c[..., RATIO] / np.maximum(c[..., OUT], 1), 2)
    return f.astype("float32")


def slow_down(Xa, Xb, k, count_cols):
    """Chia tốc độ cho k (một số, hoặc một giá trị cho mỗi cửa sổ). Các tỉ lệ giữ nguyên."""
    k = np.broadcast_to(np.asarray(k, dtype="float64"), len(Xa))[:, None]
    Xa, Xb = Xa.copy(), Xb.copy()
    Xa[:, :, count_cols] = np.log1p(np.expm1(Xa[:, :, count_cols]) / k[:, :, None])
    for j in (UNREP, ONEWAY, OUT):
        Xb[:, :, j] = np.log1p(np.expm1(Xb[:, :, j]) / k)
    return Xa, Xb


def scale_scan(Xa, k, features):
    """Quét nhanh hơn k lần (k < 1: chậm hơn): nhân số đích, số đích từ chối, số IP hỏi ARP. Tỉ lệ từ chối giữ nguyên."""
    k = np.broadcast_to(np.asarray(k, dtype="float64"), len(Xa))[:, None, None]
    cols = [features.index(f) for f in LAN_COUNTS]
    Xa = Xa.copy()
    Xa[:, :, cols] = np.log1p(np.expm1(Xa[:, :, cols]) * k)
    return Xa


def add_replies(Xb, ratio, rng):
    """Server trả lời `ratio` số gói của luồng một chiều (một số, hoặc một giá trị cho mỗi cửa sổ).

    Luồng không còn [UNREPLIED]. Nếu trả lời từ 10% trở lên thì cũng không còn tính là một chiều.
    """
    ratio = np.broadcast_to(np.asarray(ratio, dtype="float64"), len(Xb))
    c = _counts(Xb)
    c[..., RATIO] += rng.binomial(np.rint(c[..., ONEWAY]).astype("int64"), ratio[:, None])
    c[..., [UNREP, FLOWS, TOP1]] = 0
    c[ratio * MAX_REPLY_INV >= 1, :, ONEWAY] = 0
    return _features(c)


def splice_onset(Xa, Xb, Pa, Pb, age):
    """Giữ `age` giây cuối của (Xa, Xb), các giây trước đó lấy từ (Pa, Pb). age: một giá trị cho mỗi cửa sổ."""
    out = []
    for F, P in [(Xa, Pa), (Xb, Pb)]:
        before = np.arange(F.shape[1])[None, :] < F.shape[1] - np.asarray(age)[:, None]
        out.append(np.where(before[..., None], P, F))
    return out


def add_stream(Xb, Xs):
    """Cộng bộ đếm của cửa sổ stream Xs vào Xb (hai mảng cùng số cửa sổ)."""
    a, s = _counts(Xb), _counts(Xs)
    c = a + s
    c[..., TOP1] = np.maximum(a[..., TOP1], s[..., TOP1])
    return _features(c)


def stream_windows(Xb, y, idx):
    """Các cửa sổ Normal trong idx mà thiết bị đang stream UDP hai chiều ra ngoài."""
    c = np.expm1(Xb[idx][:, :, [ONEWAY, OUT]]).mean(axis=1)      # trung bình: video tải theo từng đợt nên trung vị có thể bằng 0
    return idx[(y[idx] == 0) & (c[:, 1] >= STREAM_PPS) & (MAX_REPLY_INV * c[:, 0] < c[:, 1])]


def hide_flood(Xa, normal_a, rng):
    """Nhánh pcap khi flood UDP có trả lời: luồng hai chiều bị router offload nên pcap chỉ còn traffic nền."""
    return normal_a[rng.integers(0, len(normal_a), len(Xa))]


def augment(Xa, Xb, y, normal_a, normal_b, streams, rng, features, p_onset=P_ONSET):
    """Một bản tăng cường mới của các cửa sổ tấn công (y > 0).

    normal_a, normal_b: hai nhánh của cùng các cửa sổ Normal; streams: nhánh B của các cửa sổ stream.
    Tất cả lấy trong cùng tập với các cửa sổ tấn công (train hoặc val).
    features: tên các đặc trưng nhánh pcap, đúng thứ tự cột của Xa.
    """
    n = len(y)
    count_cols = [features.index(f) for f in COUNT_FEATURES]
    lan_cols = [features.index(f) for f in LAN_FEATURES]
    rate = np.maximum(np.expm1(Xa[:, :, count_cols[0]]).mean(1), np.expm1(Xb[:, :, ONEWAY]).mean(1))
    k = np.exp(rng.uniform(0, np.log(np.clip(rate / RATE_MIN, 1, RATE_MAX_DIV))))
    k[rng.random(n) > P_SLOW] = 1
    Xa, Xb = slow_down(Xa, Xb, k, count_cols)

    r = np.where((y == 3) & (rng.random(n) < P_REPLY))[0]
    Xb[r] = add_replies(Xb[r], rng.uniform(0.002, MAX_REPLY, len(r)), rng)
    Xa[r] = hide_flood(Xa[r], normal_a, rng)

    f = np.where((y != SCAN) & (rng.random(n) < P_LAN))[0]
    Xa[np.ix_(f, range(Xa.shape[1]), lan_cols)] = normal_a[rng.integers(0, len(normal_a), len(f))][:, :, lan_cols]
    s = np.where((y == SCAN) & (rng.random(n) < P_SCALE))[0]
    targets, arp = np.expm1(Xa[s][:, -1][:, [features.index("lan_targets"), features.index("lan_arp")]]).T
    slowest = np.where(targets >= SCAN_FLOOR, SCAN_FLOOR / np.maximum(targets, 1), ARP_FLOOR / np.maximum(arp, 1))      # quét cổng, quét ping
    slowest = np.log(np.minimum(slowest, 1))
    Xa[s] = scale_scan(Xa[s], np.exp(rng.uniform(slowest, np.log(SCAN_FASTER))), features)

    o = np.where(rng.random(n) < p_onset)[0]                      # trước add_stream, để stream trải suốt cửa sổ
    j = rng.integers(0, len(normal_a), len(o))
    Xa[o], Xb[o] = splice_onset(Xa[o], Xb[o], normal_a[j], normal_b[j], rng.integers(ONSET_MIN, Xb.shape[1], len(o)))
    if len(streams):
        s = np.where(rng.random(n) < P_STREAM)[0]
        Xb[s] = add_stream(Xb[s], streams[rng.integers(0, len(streams), len(s))])
    return Xa, Xb
