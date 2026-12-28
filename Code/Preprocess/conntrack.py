"""Đọc bảng conntrack và tính 7 bộ đếm UDP theo (IP, giây), cùng cách với ConntrackPoller và CtTimeline trong C++.

Khác C++ một chỗ: BASELINE = 3 bản chụp đầu chỉ lấy mốc (C++ hiện lấy 1).
"""
import mmap
import re

import numpy as np
import pandas as pd

from config import (BASELINE, KEEP_MISSING, LAN_MASK, LAN_NET, MAX_REPLY_INV, MAX_SNAP_GAP, SEE_UDP, SYNC_PERIOD, VICTIM_IP, WINDOW, ip)

CT_COUNTERS = ["ct_udp_unrep_pkts", "ct_udp_unrep_flows", "ct_udp_top1_pkts", "ct_udp_new_flows",
               "ct_udp_oneway_pkts", "ct_udp_out_pkts", "ct_udp_in_pkts"]
_UDP = re.compile(rb"^ipv4\s+2\s+udp\s+17\s+\d+\s+src=(\S+) dst=(\S+) sport=(\d+) dport=(\d+) packets=(\d+) bytes=\d+ "
                  rb"(\[UNREPLIED\] )?src=\S+ dst=\S+ sport=\d+ dport=\d+ packets=(\d+)", re.M)
_BEGIN = re.compile(rb"#BEGIN seq=(\d+) t=([\d.]+) uptime=([\d.]+)")
_ips = {}


def _ip(b):
    if b not in _ips:
        _ips[b] = ip(b.decode())
    return _ips[b]


def _rows(block, gen):
    """Các luồng UDP từ thiết bị trong LAN ra ngoài của một bản chụp."""
    for src, dst, sport, dport, po, unrep, pi in _UDP.findall(block):
        s, d = _ip(src), _ip(dst)
        if s & LAN_MASK == LAN_NET and d & LAN_MASK != LAN_NET and not 224 <= d >> 24 <= 239 and d >> 24 not in (127, 255):
            yield gen, s, d, int(sport), int(dport), int(po), int(pi), bool(unrep)


def read_snapshots(path):
    """Trả về (flows, snaps). Bản chụp không có #END (file bị cắt) thì bỏ.

    snaps.t là thời điểm chụp thật. Một số phiên ghi t cắt xuống giây nguyên, làm lộ ra các khoảng "hở 2 giây" giả;
    uptime thì luôn đủ lẻ, nên t = uptime + độ lệch lớn nhất giữa hai đồng hồ.
    """
    rows, parts, snaps = [], [np.zeros((0, 8), "int64")], []
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        a = m.find(b"#BEGIN")
        while a >= 0:
            b = m.find(b"\n#BEGIN", a)
            block = m[a:b if b >= 0 else len(m)]
            head = _BEGIN.match(block)
            if head and b"\n#END" in block[-200:]:
                rows.extend(_rows(block, len(snaps)))
                snaps.append((int(head[1]), float(head[2]), float(head[3])))
                if len(rows) > 200_000:                    # gom thành mảng số để không tốn bộ nhớ ở phiên dài
                    parts.append(np.array(rows, "int64"))
                    rows = []
            a = b + 1 if b >= 0 else -1
    snaps = pd.DataFrame(snaps, columns=["seq", "t", "uptime"])
    snaps["t"] = snaps.uptime + (snaps.t - snaps.uptime).max()
    parts.append(np.array(rows, "int64").reshape(-1, 8))
    flows = pd.DataFrame(np.concatenate(parts), columns=["gen", "src", "dst", "sport", "dport", "po", "pi", "unrep"])
    return flows.groupby(["src", "dst", "sport", "dport", "gen"], as_index=False).max(), snaps     # đôi khi một luồng bị in hai lần


def _sync_like_offload(f, t):
    """Giả lập nhịp đồng bộ của offload: số đếm trong bản chụp là số đếm ở lần đồng bộ gần nhất."""
    tk, tp = t[f.gen], t[np.maximum(f.gen - 1, 0)]
    tick = np.floor(tk / SYNC_PERIOD)
    frac = np.clip((tick * SYNC_PERIOD - tp) / np.maximum(tk - tp, 1e-3), 0, 1)
    follows = ~f["first"] & (f.gen_gap == 1)
    for c in ("po", "pi"):
        prev = f[c].shift(fill_value=0)
        v = np.where(follows & (f[c] >= prev), prev + np.round((f[c] - prev) * frac), f[c])
        stale = follows & (np.floor(tp / SYNC_PERIOD) == tick) & (f[c] > SEE_UDP)       # chưa có lần đồng bộ mới: đứng yên
        f[c] = pd.Series(v, f.index).mask(stale).ffill().astype("int64")


def ct_counters(flows, snaps, simulate_offload=False):
    """Trả về (counters theo (ip, sec), covered). Giây không có trong covered là THIẾU số liệu, không phải bằng 0.

    Cột ct_udp_watch_pkts (gói tới IP nạn nhân) chỉ dùng để gán nhãn.
    """
    t = snaps.t.values
    f = flows.sort_values(["src", "dst", "sport", "dport", "gen"], ignore_index=True)
    key = f.groupby(["src", "dst", "sport", "dport"], sort=False).ngroup()
    f["gen_gap"] = f.gen.diff().fillna(0).astype("int64")
    f["first"] = (key != key.shift()) | (f.gen_gap > KEEP_MISSING + 1)
    if simulate_offload:
        _sync_like_offload(f, t)
    for c, d in (("po", "d_out"), ("pi", "d_in")):
        prev = f[c].shift(fill_value=0).where(~f["first"], 0)
        f[d] = np.where(f[c] >= prev, f[c] - prev, f[c])              # bộ đếm lùi: luồng được tạo lại, đếm lại từ 0
    f = f[f.gen >= BASELINE].assign(key=key, run=f["first"].cumsum()).reset_index(drop=True)

    # tổng 10 bản chụp gần nhất của từng luồng
    pos = f.run.values * (len(t) + WINDOW) + f.gen.values
    before = np.searchsorted(pos, pos - WINDOW, side="right")
    before = np.maximum(before, np.searchsorted(pos, f.run.values * (len(t) + WINDOW), side="left"))
    win = {c: np.r_[0, f[c].cumsum().values] for c in ("d_out", "d_in")}
    w_out, w_in = (win[c][1:] - win[c][before] for c in ("d_out", "d_in"))
    active = (f.unrep == 1) & (f.d_out > 0)
    g = pd.DataFrame({"ip": f.src, "gen": f.gen, "ct_udp_unrep_pkts": f.d_out.where(active, 0), "ct_udp_unrep_flows": active.astype("int64"),
                      "top": f.d_out.where(active, 0), "ct_udp_new_flows": f["first"].astype("int64"),
                      "ct_udp_oneway_pkts": np.where(MAX_REPLY_INV * w_in < w_out, f.d_out, 0),
                      "ct_udp_out_pkts": f.d_out, "ct_udp_in_pkts": f.d_in, "ct_udp_watch_pkts": f.d_out.where(f.dst == VICTIM_IP, 0)}).groupby(["ip", "gen"])
    c = g.sum().drop(columns="top").assign(ct_udp_top1_pkts=g.top.max()).reset_index()

    # bản chụp k phủ các giây floor(t[k-1]) .. floor(t[k]) - 1, chia đều như CtTimeline::add
    sec = np.floor(t).astype("int64")
    end = sec - 1
    start = np.minimum(np.r_[sec[0], sec[:-1]], end)
    gap_ok = np.r_[False, np.diff(t) <= MAX_SNAP_GAP]
    good = (np.arange(len(t)) >= BASELINE) & gap_ok
    covered = set()
    for a, b in zip(start[good], end[good]):
        covered.update(range(a, b + 1))
    covered -= {s for a, b in zip(start[~good], end[~good]) for s in range(a, b + 1)}
    n = (end - start + 1)[c.gen]
    r = c.loc[np.repeat(c.index.values, n)].reset_index(drop=True)
    k = np.concatenate([np.arange(x) for x in n]) if len(n) else np.zeros(0, "int64")
    n = np.repeat(n, n)
    r["sec"] = start[r.gen] + k
    for col in ("ct_udp_unrep_pkts", "ct_udp_top1_pkts", "ct_udp_oneway_pkts", "ct_udp_out_pkts", "ct_udp_in_pkts", "ct_udp_watch_pkts"):
        r[col] = r[col] // n + (k < r[col] % n)
    r["ct_udp_new_flows"] = r.ct_udp_new_flows.where(k == 0, 0)
    how = {col: "sum" for col in [*CT_COUNTERS, "ct_udp_watch_pkts"]} | {"ct_udp_unrep_flows": "max"}
    out = r.groupby(["ip", "sec"]).agg(how)
    return out[out.index.get_level_values("sec").isin(covered)], np.array(sorted(covered), "int64")


def victim_talkers(path):
    """{(IP nguồn, cổng nguồn, cổng đích): số gói} của các luồng UDP tới nạn nhân trong conntrack_start/end.txt."""
    if not path.exists():
        return {}
    return {(r[1], r[3], r[4]): r[5] for r in _rows(path.read_bytes(), 0) if r[2] == VICTIM_IP}
