"""Đặc trưng nhánh conntrack (UDP) theo (thiết bị, giây), tính từ bản chụp conntrack mỗi giây.

Cho kết quả giống hệt chương trình C++ (Code/C++: conntrack.cpp, features.cpp, pipeline.cpp). Sửa bên này
thì phải sửa bên kia.

    ct, covered = read_conntrack(session_dir / "conntrack_snapshots.txt")   # bộ đếm theo (ip, sec)
    feat_ct = make_ct_features(counters)                                    # 7 đặc trưng

7 bộ đếm mỗi giây, chỉ tính luồng UDP từ thiết bị trong LAN ra ngoài:

| Bộ đếm               | Ý nghĩa                                                                  |
|----------------------|--------------------------------------------------------------------------|
| ct_udp_unrep_pkts    | gói ra của các luồng còn [UNREPLIED]                                     |
| ct_udp_unrep_flows   | số luồng [UNREPLIED] có gói mới                                          |
| ct_udp_top1_pkts     | gói ra của luồng [UNREPLIED] lớn nhất                                    |
| ct_udp_new_flows     | số luồng mới                                                             |
| ct_udp_oneway_pkts   | gói ra của các luồng gần như một chiều: trong 10 bản chụp gần nhất, gói  |
|                      | vào < 1/10 gói ra. Khác [UNREPLIED], cờ này mất ngay khi có một trả lời  |
| ct_udp_out_pkts      | gói ra của mọi luồng, kể cả stream camera, video, họp trực tuyến         |
| ct_udp_in_pkts       | gói trả lời của mọi luồng                                                |
"""
import math
import re
from collections import deque

import numpy as np
import pandas as pd

WINDOW = 10         # số bản chụp (≈ giây) để xét một luồng có một chiều không
MAX_REPLY_INV = 10  # một chiều: gói vào < 1/10 gói ra
KEEP_MISSING = 60   # vẫn nhớ một luồng chừng này bản chụp sau lần cuối thấy nó (bảng đôi khi bị đọc sót dòng)
MAX_SPREAD = 60     # mất bản chụp: chia đều phần tăng cho tối đa chừng này giây

CT_COUNTERS = ["ct_udp_unrep_pkts", "ct_udp_unrep_flows", "ct_udp_top1_pkts", "ct_udp_new_flows",
               "ct_udp_oneway_pkts", "ct_udp_out_pkts", "ct_udp_in_pkts"]
CT_FEATURES = ["ct_unrep_pps", "ct_unrep_flows", "ct_top1_share", "ct_new_flows",
               "ct_oneway_pps", "ct_udp_out_pps", "ct_udp_reply_ratio"]

_UDP = re.compile(r"^ipv4\s+2\s+udp\s+17\s+\d+\s+src=(\S+) dst=(\S+) sport=(\d+) dport=(\d+) packets=(\d+) bytes=\d+ "
                  r"(\[UNREPLIED\] )?src=\S+ dst=\S+ sport=\d+ dport=\d+ packets=(\d+)")
_BEGIN_T = re.compile(r" t=([\d.]+)")


def _snapshots(path):
    """Lần lượt trả về (thời điểm, các dòng UDP). Khối thiếu #END (file bị cắt) hoặc thiếu thời điểm bị bỏ."""
    ts, rows = None, []
    with open(path, errors="replace") as f:
        for line in f:
            if line[0] == "#":
                if line.startswith("#BEGIN"):
                    m = _BEGIN_T.search(line)
                    ts, rows = float(m[1]) if m else None, []
                elif line.startswith("#TS"):
                    ts, rows = float(line.split()[1]), []
                elif line.startswith("#END"):
                    if ts is not None:
                        yield ts, rows
                    ts = None
                else:  # #ARP
                    ts = None
            elif ts is not None and " udp " in line:
                m = _UDP.match(line)
                if m:
                    rows.append(m.groups())


def _is_local(ip, lan_prefix):
    first = int(ip.split(".", 1)[0])
    return ip.startswith(lan_prefix) or 224 <= first <= 239 or first in (127, 255)


def read_conntrack(path, lan_prefix="192.168.1.", watch_ip=None):
    """Đọc conntrack_snapshots.txt (khối #BEGIN ... t=...) hoặc log dạng #TS.

    Trả về (counters, covered):
      counters  DataFrame [ip, sec, *CT_COUNTERS], chỉ gồm (ip, giây) có số liệu khác 0; phần còn lại điền 0
      covered   các giây có conntrack bao phủ. Giây ngoài danh sách này là THIẾU số liệu, không phải bằng 0

    watch_ip: nếu có, thêm cột ct_udp_watch_pkts = gói UDP gửi tới IP này. Chỉ dùng để gán nhãn (IP nạn nhân),
    không phải đặc trưng; chương trình C++ không có cột này.

    Phần tăng giữa hai bản chụp ts_{k-1} và ts_k được gán cho các giây floor(ts_{k-1}) .. floor(ts_k) - 1.
    """
    flows = {}   # luồng -> [gói ra tích lũy, gói vào tích lũy, bản chụp thấy gần nhất, deque[(bản chụp, ra, vào)]]
    acc, covered = {}, set()
    prev_ts = None
    for gen, (ts, rows) in enumerate(_snapshots(path)):
        snap = {}
        for src, dst, sport, dport, po, unreplied, pi in rows:
            if not src.startswith(lan_prefix) or _is_local(dst, lan_prefix):
                continue
            key, po, pi = (src, dst, sport, dport), int(po), int(pi)
            f = flows.get(key)
            new = f is None
            if new:
                f = flows[key] = [0, 0, gen, deque()]
            # bộ đếm nhỏ hơn lần trước: luồng đã hết hạn rồi được tạo lại, đếm lại từ 0
            d_out = po - f[0] if po >= f[0] else po
            d_in = pi - f[1] if pi >= f[1] else pi
            f[:3] = po, pi, gen
            if gen == 0:  # bản chụp đầu chỉ lấy mốc
                continue
            w = f[3]
            w.append((gen, d_out, d_in))
            while w[0][0] <= gen - WINDOW:
                w.popleft()
            c = snap.setdefault(src, [0] * 8)
            if unreplied and d_out > 0:
                c[0] += d_out
                c[1] += 1
                c[2] = max(c[2], d_out)
            c[3] += new
            if d_out > 0 and MAX_REPLY_INV * sum(x[2] for x in w) < sum(x[1] for x in w):
                c[4] += d_out
            c[5] += d_out
            c[6] += d_in
            if dst == watch_ip:
                c[7] += d_out
        flows = {k: f for k, f in flows.items() if gen - f[2] <= KEEP_MISSING}

        if gen > 0:
            end = math.floor(ts) - 1
            start = max(min(math.floor(prev_ts), end), end - MAX_SPREAD + 1)
            n = end - start + 1
            covered.update(range(start, end + 1))
            for ip, c in snap.items():
                if not any(c):
                    continue
                for k in range(n):
                    a = acc.setdefault((ip, start + k), [0] * 8)
                    for j in (0, 2, 4, 5, 6, 7):
                        a[j] += c[j] // n + (k < c[j] % n)
                    a[1] = max(a[1], c[1])
                    a[3] += c[3] if k == 0 else 0
        prev_ts = ts
    counters = pd.DataFrame([(*k, *v) for k, v in acc.items()], columns=["ip", "sec", *CT_COUNTERS, "ct_udp_watch_pkts"])
    if watch_ip is None:
        counters = counters.drop(columns="ct_udp_watch_pkts")
    return counters.sort_values(["ip", "sec"]).reset_index(drop=True), np.array(sorted(covered), dtype="int64")


def udp_twoway_from_pcap(out, inn):
    """3 bộ đếm mới tính từ gói pcap, cho phiên không có conntrack mỗi giây. 4 bộ đếm đầu: ct_udp_from_pcap().

    out, inn: kết quả của clean_packets() trong data_processing.ipynb. Trả về DataFrame theo (mac, sec).
    Luồng bị router offload không có trong pcap, nên số đếm này thấp hơn conntrack thật.
    """
    key = ["mac", "peer", "dev_port", "peer_port"]
    o = out[(out.scope == "ext") & (out.proto == 17)]
    i = inn[(inn.scope == "ext") & (inn.proto == 17)]
    o = o.rename(columns={"ip_dst": "peer", "sport": "dev_port", "dport": "peer_port"})[key + ["sec"]].assign(o=1, i=0)
    i = i.rename(columns={"ip_src": "peer", "dport": "dev_port", "sport": "peer_port"})[key + ["sec"]].assign(o=0, i=1)
    f = pd.concat([o, i]).groupby(key + ["sec"], as_index=False)[["o", "i"]].sum()   # đã xếp theo (luồng, giây)

    # tổng của luồng trong WINDOW giây gần nhất: tổng tích lũy tới giây này trừ tổng tích lũy trước cửa sổ
    flow = f.groupby(key, sort=False).ngroup().values
    sec = f.sec.values - (f.sec.min() if len(f) else 0)
    step = int(sec.max()) + WINDOW + 1 if len(f) else 1
    pos = flow * step + sec
    before = np.searchsorted(pos, pos - WINDOW, side="right")
    first = np.searchsorted(pos, flow * step, side="left")
    before = np.maximum(before, first)
    cum = {c: np.r_[0, f[c].cumsum().values] for c in ("o", "i")}
    win = {c: cum[c][1:] - cum[c][before] for c in ("o", "i")}
    f["oneway"] = np.where(MAX_REPLY_INV * win["i"] < win["o"], f.o, 0)
    return f.groupby(["mac", "sec"]).agg(ct_udp_oneway_pkts=("oneway", "sum"), ct_udp_out_pkts=("o", "sum"),
                                         ct_udp_in_pkts=("i", "sum"))


def make_ct_features(c):
    """7 đặc trưng nhánh B từ 7 bộ đếm. 4 cột đầu giống hệt mô hình cũ."""
    return pd.DataFrame({
        "ct_unrep_pps": np.log1p(c.ct_udp_unrep_pkts),
        "ct_unrep_flows": np.log1p(c.ct_udp_unrep_flows),
        "ct_top1_share": c.ct_udp_top1_pkts / c.ct_udp_unrep_pkts.clip(lower=1),
        "ct_new_flows": np.log1p(c.ct_udp_new_flows),
        "ct_oneway_pps": np.log1p(c.ct_udp_oneway_pkts),
        "ct_udp_out_pps": np.log1p(c.ct_udp_out_pkts),
        "ct_udp_reply_ratio": (c.ct_udp_in_pkts / c.ct_udp_out_pkts.clip(lower=1)).clip(upper=2),
    }).astype("float32")
