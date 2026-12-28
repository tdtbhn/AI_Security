"""Gán nhãn từng giây từ bằng chứng trong dữ liệu. Không dùng khoảng thời gian trong manifest vì hay sai."""
import re

import numpy as np
import pandas as pd

from clean import is_syn, lan_host
from config import GATEWAY_14_MAC, MARGIN, MEMORY, MIN_FLOOD_S, MIN_PPS, SCAN_MIN_TARGETS, SCAN_MIN_TARGETS_DEFAULT, SCAN_TURN_GAP, VICTIM_IP
from counters import distinct_60

SCANNER = re.compile(r"^(R\d)_(?:recon_(?:icmp|syn|connect|udp)|bruteforce_telnet)_((?:camera|gateway)_\d+)_")

# ------ Flood -----------------------------------------------------------------------------------------------

def flood_segments(rate):
    """[(giây đầu, giây cuối, gói/giây)] của các đợt flood. rate: số gói tới nạn nhân theo giây."""
    rate = rate.reindex(range(rate.index.min(), rate.index.max() + 1), fill_value=0)
    busy = rate[rate >= MIN_PPS]
    if len(busy) < MIN_FLOOD_S:
        return []
    above = rate >= max(MIN_PPS / 2, 0.25 * busy.median())
    kept = above[::-1].rolling(MARGIN, min_periods=1).mean()[::-1] >= 0.6      # giữ được ít nhất 3 trong 5 giây: bỏ các gói bắn thử
    hot = rate.index[above].values
    segs = []
    for g in np.split(hot, np.where(np.diff(hot) > MARGIN + 1)[0] + 1):        # một giây bằng 0 giữa flood là do nhịp đồng bộ của offload
        g = g[np.argmax(kept.loc[g].values):] if kept.loc[g].any() else g[:0]
        if len(g) >= MIN_FLOOD_S:
            segs.append((int(g[0]), int(g[-1]), float(rate.loc[g[0]:g[-1]].median())))
    return segs


def find_floods(out, ct):
    """[(mac, lớp, đầu, cuối, tốc độ, nguồn)]. SYN và ICMP đếm từ pcap; UDP luôn đếm từ conntrack vì pcap không thấy."""
    v = out[out.ip_dst == VICTIM_IP]
    counts = [("syn", "pcap", v[is_syn(v)].groupby(["mac", "sec"]).size()), ("icmp", "pcap", v[(v.proto == 1) & (v.icmp_type == 8)].groupby(["mac", "sec"]).size())]
    if ct is not None:
        counts.append(("udp", "conntrack", ct.ct_udp_watch_pkts[ct.ct_udp_watch_pkts > 0]))
    return [(m, cls, a, b, r, src) for cls, src, n in counts for m, g in n.groupby(level=0) for a, b, r in flood_segments(g.droplevel(0))]

# ------ Quét ------------------------------------------------------------------------------------------------

def find_scans(sid, out, arp, mac_of):
    """(mac máy quét, [(đầu, cuối)] các lượt, các giây là scan). None nếu không phải phiên quét."""
    m = SCANNER.match(sid)
    if not m or m[1] == "R6":
        return None
    kind, scanner = m[1], GATEWAY_14_MAC if m[2].startswith("gateway") else mac_of(m[2])
    if kind == "R1":
        p = arp[arp.mac == scanner].assign(target=lambda d: d.ip_dst)
    else:
        p = out[(out.mac == scanner) & lan_host(out.ip_dst)]
        p = p[p.proto == 17] if kind == "R4" else p[is_syn(p)]
        if p.empty:
            return scanner, [], np.zeros(0, "int64")
        p = p[p.ip_dst == p.groupby("ip_dst").dport.nunique().idxmax()].assign(target=lambda d: d.dport)
    enough = distinct_60(p, ["target"]) >= SCAN_MIN_TARGETS.get(kind, SCAN_MIN_TARGETS_DEFAULT)
    if not enough.any():
        return scanner, [], np.zeros(0, "int64")
    enough = enough[enough].index.get_level_values("sec").values
    s = np.unique(p.sec.values)
    turns = [(int(g[0]), int(g[-1])) for g in np.split(s, np.where(np.diff(s) > SCAN_TURN_GAP)[0] + 1)]
    hit = np.concatenate([enough[(enough >= a) & (enough <= b)] for a, b in turns])
    return scanner, turns, hit

# ------ Ghép nhãn --------------------------------------------------------------------------------------------

def label_seconds(cnt, out, inn, ct, floods, scan, hidden, sid, mac_of):
    """Series nhãn theo index của cnt. hidden: máy đang flood UDP mà không nguồn nào đo được theo giây."""
    lab = pd.Series("normal", index=cnt.index)
    m, s = cnt.index.get_level_values("mac").values, cnt.index.get_level_values("sec").values
    last = s.max()
    # mọi giây còn dính tới nạn nhân mà không phải flood rõ ràng: ignore
    talk = pd.concat([out.loc[out.ip_dst == VICTIM_IP, ["mac", "sec"]], inn.loc[inn.ip_src == VICTIM_IP, ["mac", "sec"]]])
    if ct is not None:
        talk = pd.concat([talk, ct.index[ct.ct_udp_watch_pkts > 0].to_frame(index=False)])
    for k, g in talk.groupby("mac").sec:
        lab[(m == k) & (s >= g.min() - MARGIN) & (s <= g.max() + MARGIN)] = "ignore"
    for k, cls, a, b, *_ in floods:
        if cls == "syn":                       # máy bắn SYN còn giữ hàng trăm kết nối tới nạn nhân sau khi ngừng bắn
            lab[(m == k) & (s > b)] = "ignore"
    for k, cls, a, b, *_ in floods:
        lab[(m == k) & (s >= a) & (s <= b)] = cls
        lab[(m == k) & (((s >= a - MARGIN) & (s <= a)) | ((abs(s - b) <= MARGIN) & (b < last - 1)))] = "ignore"
    lab[np.isin(m, list(hidden))] = "ignore"
    if scan:
        k, turns, hit = scan
        for a, b in turns:
            lab[(m == k) & (s >= a - MARGIN) & (s <= b + MEMORY)] = "ignore"      # bộ đếm LAN còn nhớ lượt quét 60 giây
        lab[(m == k) & np.isin(s, hit)] = "scan"
    r6 = SCANNER.match(sid)
    if r6 and r6[1] == "R6":                   # dò mật khẩu: khoảng một kết nối mỗi phút, quá ít để học; cũng không phải normal
        lab[m == (GATEWAY_14_MAC if r6[2].startswith("gateway") else mac_of(r6[2]))] = "ignore"
    return lab
