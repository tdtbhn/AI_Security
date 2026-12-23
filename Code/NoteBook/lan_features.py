"""Đặc trưng nhận ra quét mạng trong LAN (recon), theo (thiết bị, giây), tính từ pcap trên br-lan.

Vì sao cần? 16 đặc trưng pcap và 7 đặc trưng conntrack chỉ đếm traffic đi RA NGOÀI, còn quét cổng diễn ra
trong LAN nên hoàn toàn không hiện ở đó. Quét lại rất chậm (0,2–4 gói/giây), nên tốc độ không nói lên gì.
Dấu hiệu là thiết bị gõ vào nhiều ĐÍCH KHÁC NHAU, và hầu hết đích từ chối.

Mỗi bộ đếm là số thứ khác nhau trong MEMORY = 60 giây gần nhất, kể cả giây đang xét:

| Bộ đếm          | Đếm cái gì                                                                                  |
|-----------------|---------------------------------------------------------------------------------------------|
| lan_targets_60  | (IP, giao thức, cổng) trong LAN mà thiết bị gửi SYN hoặc UDP tới                             |
| lan_refused_60  | đích trong số đó đã từ chối: trả lời TCP RST, hoặc ICMP "unreachable"                       |
| lan_arp_60      | IP mà thiết bị hỏi bằng ARP. Quét ping gõ vào IP không có máy nào chỉ để lại dấu vết ở đây   |

Đếm CỔNG khác nhau chứ không đếm gói. Khi điện thoại mở app xem camera trong LAN, camera cũng bắn UDP dò đường
và bị từ chối nhiều gói, nhưng phần lớn đích của nó không từ chối; máy quét thì gần như đích nào cũng từ chối.

Chỉ tính là "từ chối" khi thiết bị vừa gõ vào đúng đích đó trong 60 giây trước. Nếu không, máy BỊ quét cũng nhận
nhiều RST từ máy quét và trông như đang đi quét.

Trên router chỉ cần một bảng "đích -> giây gõ gần nhất, giây bị từ chối gần nhất" cho mỗi thiết bị, xóa mục cũ hơn
60 giây.
"""
import numpy as np
import pandas as pd

MEMORY = 60
LAN_COUNTERS = ["lan_targets_60", "lan_refused_60", "lan_arp_60"]
MIN_TARGETS = 5       # tỉ lệ từ chối chia cho ít nhất 5 đích: gõ 1 đích và bị từ chối là chuyện thường, không phải quét
LAN_FEATURES = ["lan_targets", "lan_refused", "lan_refused_share", "lan_arp"]


def _distinct(d, key):
    """Số giá trị khác nhau của `key` trong MEMORY giây gần nhất. Trả về Series theo (mac, sec), chỉ các giây > 0."""
    x = d[["mac", *key, "sec"]].drop_duplicates().sort_values("sec")
    if len(x) == 0:
        return pd.Series(dtype="int64", index=pd.MultiIndex.from_arrays([[], []], names=["mac", "sec"]))
    # mỗi lần gặp có hiệu lực tới khi hết 60 giây, hoặc tới lần gặp sau của cùng đích (để không đếm hai lần)
    end = np.minimum(x.sec + MEMORY, x.groupby(["mac", *key]).sec.shift(-1).fillna(np.inf)).astype("int64")
    delta = pd.concat([x[["mac", "sec"]].assign(d=1), x[["mac"]].assign(sec=end, d=-1)]).groupby(["mac", "sec"]).d.sum()
    out = {mac: g.droplevel(0).reindex(range(g.index[0][1], g.index[-1][1] + 1), fill_value=0).cumsum()
           for mac, g in delta.groupby(level=0)}
    out = pd.concat(out, names=["mac", "sec"])
    return out[out > 0]


def lan_counters(out, inn, arp, lan_prefix="192.168.1."):
    """out, inn: kết quả của clean_packets(). arp: các gói hỏi ARP, cột [mac, sec, ip_dst]."""
    unicast = lambda ip: ip.str.startswith(lan_prefix) & ~ip.str.endswith(".255")
    syn = (out.proto == 6) & (out.tcp_flags & 0x12 == 0x02)
    probes = out[(syn | (out.proto == 17)) & unicast(out.ip_dst)]
    key = ["mac", "ip", "proto", "port"]
    probes = probes.rename(columns={"ip_dst": "ip", "dport": "port"})[key + ["sec"]].astype({"proto": "int64", "port": "int64"}).drop_duplicates()

    i = inn[unicast(inn.ip_src)]
    rst = i[(i.proto == 6) & (i.tcp_flags & 0x04 > 0)]
    unreach = i[(i.proto == 1) & (i.icmp_type == 3)]        # sport, dport ở đây là của gói UDP gốc nằm bên trong gói ICMP
    refused = pd.concat([rst.assign(port=rst.sport)] + [unreach.assign(port=unreach.dport, proto=p) for p in (17, 6)])
    refused = refused.rename(columns={"ip_src": "ip"})[key + ["sec"]].astype({"proto": "int64", "port": "int64"}).drop_duplicates()
    knocked = pd.merge_asof(refused.sort_values("sec"), probes.sort_values("sec").assign(hit=True), on="sec", by=key, tolerance=MEMORY - 1)
    refused = knocked[knocked.hit.notna()]
    return pd.concat([_distinct(probes, key[1:]).rename("lan_targets_60"),
                      _distinct(refused, key[1:]).rename("lan_refused_60"),
                      _distinct(arp, ["ip_dst"]).rename("lan_arp_60")], axis=1).fillna(0).astype("int64")


def make_lan_features(c):
    """4 đặc trưng từ 3 bộ đếm."""
    return pd.DataFrame({
        "lan_targets": np.log1p(c.lan_targets_60),
        "lan_refused": np.log1p(c.lan_refused_60),
        "lan_refused_share": (c.lan_refused_60 / c.lan_targets_60.clip(lower=MIN_TARGETS)).clip(upper=1),
        "lan_arp": np.log1p(c.lan_arp_60),
    }).astype("float32")
