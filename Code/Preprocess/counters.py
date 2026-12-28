"""Bộ đếm theo (thiết bị, giây), cùng định nghĩa với FeatureExtractor trong C++."""
import numpy as np
import pandas as pd

from clean import is_syn, lan_host
from config import FLOW_TIMEOUT, MAX_REPLY_INV, MEMORY, WINDOW
from conntrack import CT_COUNTERS

# ------ Quét trong LAN: số đích khác nhau trong 60 giây gần nhất --------------------------------------------------

def distinct_60(d, key):
    x = d[["mac", *key, "sec"]].drop_duplicates().sort_values("sec")
    if x.empty:
        return pd.Series(dtype="int64", index=pd.MultiIndex.from_arrays([[], []], names=["mac", "sec"]))
    # mỗi lần gặp có hiệu lực tới khi hết 60 giây, hoặc tới lần gặp sau của cùng đích
    end = np.minimum(x.sec + MEMORY, x.groupby(["mac", *key]).sec.shift(-1).fillna(np.inf)).astype("int64")
    step = pd.concat([x[["mac", "sec"]].assign(d=1), x[["mac"]].assign(sec=end, d=-1)]).groupby(["mac", "sec"]).d.sum()
    out = {m: g.droplevel(0).reindex(range(g.index[0][1], g.index[-1][1] + 1), fill_value=0).cumsum() for m, g in step.groupby(level=0)}
    out = pd.concat(out, names=["mac", "sec"])
    return out[out > 0]


def lan_counters(out, inn, arp):
    key = ["ip", "proto", "port"]
    pick = lambda d, ip, port: d.assign(ip=d[ip], port=d[port])[["mac", *key, "sec"]].astype("int64").drop_duplicates()
    probes = pick(out[(is_syn(out) | (out.proto == 17)) & lan_host(out.ip_dst)], "ip_dst", "dport")
    i = inn[lan_host(inn.ip_src)]
    unreach = i[(i.proto == 1) & (i.icmp_type == 3)]
    refused = pd.concat([pick(i[(i.proto == 6) & (i.tcp_flags & 0x04 > 0)], "ip_src", "sport"),
                         *(pick(unreach.assign(proto=p), "ip_src", "dport") for p in (17, 6))])
    # chỉ tính là từ chối khi thiết bị vừa gõ vào đúng đích đó; nếu không, máy BỊ quét cũng trông như đang quét
    hit = pd.merge_asof(refused.sort_values("sec"), probes.sort_values("sec").assign(hit=True), on="sec", by=["mac", *key], tolerance=MEMORY - 1)
    return pd.concat([distinct_60(probes, key).rename("lan_targets_60"), distinct_60(hit[hit.hit.notna()], key).rename("lan_refused_60"),
                      distinct_60(arp, ["ip_dst"]).rename("lan_arp_60")], axis=1)

# ------ Nhánh conntrack tính từ pcap ------------------------------------------------------------------------------

def ct_from_pcap(out, inn):
    """Dự phòng cho phiên không có conntrack mỗi giây. Thiếu mọi luồng đã offload, nên KHÔNG dùng để học lớp udp."""
    key = ["mac", "peer", "dev_port", "peer_port"]
    o = out[out.ext & (out.proto == 17)].rename(columns={"ip_dst": "peer", "sport": "dev_port", "dport": "peer_port"})[key + ["t", "sec"]]
    i = inn[inn.ext & (inn.proto == 17)].rename(columns={"ip_src": "peer", "dport": "dev_port", "sport": "peer_port"})[key + ["t", "sec"]]
    o = o.join(i.groupby(key).t.min().rename("t_reply"), on=key)
    gap = o.t - o.groupby(key).t.shift()
    o["new"] = gap.isna() | (gap > FLOW_TIMEOUT)
    unrep = o[o.t_reply.isna() | (o.t < o.t_reply)].groupby(["mac", "sec", *key[1:]]).size().groupby(level=[0, 1])

    f = pd.concat([o.assign(o=1, i=0), i.assign(o=0, i=1)]).groupby(key + ["sec"], as_index=False)[["o", "i"]].sum()
    flow = f.groupby(key, sort=False).ngroup().values
    sec = f.sec.values - (f.sec.min() if len(f) else 0)
    step = int(sec.max()) + WINDOW + 1 if len(f) else 1
    pos = flow * step + sec
    before = np.maximum(np.searchsorted(pos, pos - WINDOW, side="right"), np.searchsorted(pos, flow * step, side="left"))
    win = {c: np.r_[0, f[c].cumsum().values][1:] - np.r_[0, f[c].cumsum().values][before] for c in ("o", "i")}
    f["oneway"] = np.where(MAX_REPLY_INV * win["i"] < win["o"], f.o, 0)
    two = f.groupby(["mac", "sec"]).agg(ct_udp_oneway_pkts=("oneway", "sum"), ct_udp_out_pkts=("o", "sum"), ct_udp_in_pkts=("i", "sum"))
    return pd.concat([unrep.sum().rename("ct_udp_unrep_pkts"), unrep.size().rename("ct_udp_unrep_flows"), unrep.max().rename("ct_udp_top1_pkts"),
                      o.groupby(["mac", "sec"]).new.sum().rename("ct_udp_new_flows"), two], axis=1)

# ------ Ghép lại ------------------------------------------------------------------------------------------------

def count_per_second(out, inn, arp, ct, last_sec):
    """Mọi giây từ lần đầu thấy thiết bị tới hết phiên; giây không có gói là 0."""
    o = out[out.ext].sort_values("t", kind="stable")
    gap = o.t - o.groupby(["mac", "ip_dst", "proto", "sport", "dport"]).t.shift()
    o = o.assign(syn=is_syn(o), rst=(o.proto == 6) & (o.tcp_flags & 0x04 > 0), echo=(o.proto == 1) & (o.icmp_type == 8),
                 udp=o.proto == 17, new_flow=gap.isna() | (gap > FLOW_TIMEOUT))
    by = ["mac", "sec"]
    c_out = o.groupby(by).agg(pkts_out=("t", "size"), bytes_out=("length", "sum"), syn_out=("syn", "sum"), rst_out=("rst", "sum"),
                              icmp_echo_out=("echo", "sum"), udp_out=("udp", "sum"), new_flows_out=("new_flow", "sum"), n_dst_ip=("ip_dst", "nunique"))
    c_out["top1_dst_pkts"] = o.groupby([*by, "ip_dst"]).size().groupby(level=[0, 1]).max()
    i = inn[inn.ext]
    i = i.assign(synack=(i.proto == 6) & (i.tcp_flags & 0x12 == 0x12), reply=(i.proto == 1) & (i.icmp_type == 0), udp=i.proto == 17)
    c_in = i.groupby(by).agg(pkts_in=("t", "size"), synack_in=("synack", "sum"), icmp_reply_in=("reply", "sum"), udp_in=("udp", "sum"))

    first = pd.concat([out[by], arp[by]]).groupby("mac").sec.min()
    secs = [np.arange(a, last_sec + 1) for a in first.values]
    index = pd.MultiIndex.from_arrays([np.repeat(first.index.values, [len(s) for s in secs]), np.concatenate(secs)], names=by)
    parts = [c_out, c_in, lan_counters(out, inn, arp), ct[CT_COUNTERS]]
    return pd.DataFrame(index=index).join(parts[0]).join(parts[1]).join(parts[2]).join(parts[3]).fillna(0).astype("int64")
