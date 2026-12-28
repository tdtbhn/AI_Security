"""Đặc trưng, cắt cửa sổ và chia tập. Đầu ra cùng định dạng với feature_extraction.ipynb."""
import numpy as np
import pandas as pd
from numpy.lib.stride_tricks import sliding_window_view

from config import CLASSES, FEAT, IDLE_KEEP, MAX_WINDOWS, MAX_WINDOWS_OLD, N_FOLDS, SEED, T, T_CT

# ------ 20 + 7 đặc trưng, giống compute_features() trong C++ -------------------------------------------------------

def pcap_features(c):
    p = c.pkts_out.clip(lower=1)
    return pd.DataFrame({
        "pkts_out": np.log1p(c.pkts_out), "bytes_out": np.log1p(c.bytes_out), "pkts_in": np.log1p(c.pkts_in),
        "avg_size_out": c.bytes_out / p / 1500,
        "syn_out": np.log1p(c.syn_out), "syn_share": c.syn_out / p, "rst_share": c.rst_out / p,
        "synack_per_syn": (c.synack_in / c.syn_out.clip(lower=1)).clip(upper=2),
        "icmp_echo_out": np.log1p(c.icmp_echo_out), "echo_share": c.icmp_echo_out / p,
        "reply_per_echo": (c.icmp_reply_in / c.icmp_echo_out.clip(lower=1)).clip(upper=2),
        "udp_out": np.log1p(c.udp_out), "udp_reply_ratio": (c.udp_in / c.udp_out.clip(lower=1)).clip(upper=2),
        "top1_share": c.top1_dst_pkts / p, "n_dst_ip": np.log1p(c.n_dst_ip), "newflow_share": c.new_flows_out / p,
        "lan_targets": np.log1p(c.lan_targets_60), "lan_refused": np.log1p(c.lan_refused_60),
        "lan_refused_share": (c.lan_refused_60 / c.lan_targets_60.clip(lower=5)).clip(upper=1),
        "lan_arp": np.log1p(c.lan_arp_60)}).astype("float32")


def ct_features(c):
    return pd.DataFrame({
        "ct_unrep_pps": np.log1p(c.ct_udp_unrep_pkts), "ct_unrep_flows": np.log1p(c.ct_udp_unrep_flows),
        "ct_top1_share": c.ct_udp_top1_pkts / c.ct_udp_unrep_pkts.clip(lower=1),
        "ct_new_flows": np.log1p(c.ct_udp_new_flows), "ct_oneway_pps": np.log1p(c.ct_udp_oneway_pkts),
        "ct_udp_out_pps": np.log1p(c.ct_udp_out_pkts),
        "ct_udp_reply_ratio": (c.ct_udp_in_pkts / c.ct_udp_out_pkts.clip(lower=1)).clip(upper=2)}).astype("float32")

# ------ Cắt cửa sổ ----------------------------------------------------------------------------------------------

def pick_ends(cnt, y):
    """Giây cuối của các cửa sổ hợp lệ: đủ T_CT giây liền nhau, nhánh nào có số liệu thì không được thiếu giây nào."""
    run = ((cnt.session_id != cnt.session_id.shift()) | (cnt.mac != cnt.mac.shift()) | (cnt.sec.diff() != 1)).cumsum().values
    bad = lambda ok, n: np.convolve(~ok, np.ones(n), "full")[:len(ok)] > 0.5       # có giây thiếu trong n giây gần nhất
    end = np.arange(T_CT - 1, len(cnt))
    ok = (run[end - T_CT + 1] == run[end]) & (y[end] >= 0) & ~bad(cnt.ok_pcap.values, T)[end]
    ok &= ~cnt.has_ct.values[end] | ~bad(cnt.ok_ct.values, T_CT)[end]
    return end[ok]


def thin(cnt, end, y, idle, rng):
    """Giữ 10% cửa sổ normal nhàn rỗi, rồi tối đa MAX_WINDOWS mỗi (phiên, thiết bị, nhãn). Trọng số bù lại phần đã bỏ."""
    keep = ~idle | (rng.random(len(end)) < IDLE_KEEP)
    end, weight = end[keep], np.where(idle[keep], 1 / IDLE_KEEP, 1.0)
    g = cnt.loc[end, ["session_id", "mac"]].assign(y=y[end], r=rng.random(len(end))).reset_index(drop=True)
    grp = g.groupby(["session_id", "mac", "y"])
    limit = np.where(cnt.has_ct.values[end], MAX_WINDOWS, MAX_WINDOWS_OLD)
    keep = grp.r.rank(method="first").values <= limit
    weight *= np.maximum(grp.r.transform("size").values / limit, 1)
    return end[keep], weight[keep].astype("float32")

# ------ Chia tập ------------------------------------------------------------------------------------------------

def assign_folds(meta, main):
    """{phiên: fold}. Phiên normal thu cùng ngày nằm cùng fold; mỗi fold có đủ các loại flood."""
    m = meta[main]
    s = m.groupby("session_id").agg(set=("set", "first"), start=("sec", "min"))
    attack = m[m.y > 0].groupby("session_id")
    s["cls"] = attack.y.agg(lambda v: v.mode().iloc[0]).reindex(s.index).fillna(0).astype(int)
    s["n_att"] = attack.device_id.nunique().reindex(s.index).fillna(0).astype(int)
    fold = {}
    for cls, g in s.groupby("cls"):
        if cls == 0:
            g = g.assign(unit=g["set"] + "|" + (g.start // 86400).astype(str) + "|" + g.index.str.split("_rep").str[0])
        else:
            g = g.assign(unit=g.index)
        units = list(g.sort_values(["set", "n_att"], kind="stable").unit.unique())
        if cls in (1, 3):                      # xen kẽ camera và gateway giữa các loại flood
            units[:2] = units[:2][::-1]
        snake = [*range(N_FOLDS), *reversed(range(N_FOLDS))] * (len(units) // (2 * N_FOLDS) + 1)
        of = dict(zip(units, snake))
        fold.update({sid: of[u] for sid, u in g.unit.items()})
    return fold


def make_splits(meta, main):
    fold = np.where(main, meta.session_id.map(assign_folds(meta, main)).fillna(-1), -1).astype(int)
    splits = {"holdout": {"train": np.where(fold >= 2)[0], "val": np.where(fold == 1)[0], "test": np.where(fold == 0)[0]}}
    for k in range(N_FOLDS):
        splits[f"cv{k}"] = {"train": np.where(main & (fold != k))[0], "test": np.where(fold == k)[0]}
    for g in sorted(meta.device_group[main & (meta.y > 0)].unique()):
        same = (meta.device_group == g).values
        splits[f"lodo_{g}"] = {"train": np.where(main & ~same)[0], "test": np.where(main & same)[0]}
    return splits, fold

# ------ Chạy ----------------------------------------------------------------------------------------------------

def build(cnt, events):
    cnt = cnt.sort_values(["session_id", "mac", "sec"], ignore_index=True)
    fa, fb = pcap_features(cnt), ct_features(cnt)
    y = cnt.label.map({c: k for k, c in enumerate(CLASSES)}).fillna(-1).astype(int).values
    end = pick_ends(cnt, y)
    Xa, Xb = sliding_window_view(fa.values, T, axis=0), sliding_window_view(fb.values, T_CT, axis=0)

    zero = (np.abs(fa.drop(columns="lan_arp").values).sum(1) == 0) & (cnt.lan_arp_60.values <= 3)
    quiet = lambda z, n: np.convolve(z, np.ones(n), "full")[:len(z)] > n - 0.5
    idle = quiet(zero, T)[end] & quiet(np.abs(fb.values).sum(1) == 0, T_CT)[end] & (y[end] == 0)
    end, weight = thin(cnt, end, y, idle, np.random.default_rng(SEED))

    X = np.ascontiguousarray(Xa[end - T + 1].transpose(0, 2, 1))
    X_ct = np.ascontiguousarray(Xb[end - T_CT + 1].transpose(0, 2, 1))
    cols = ["session_id", "set", "has_ct", "device_id", "device_group", "type", "sec", "t_rel", "label"]
    meta = cnt.loc[end, cols].reset_index(drop=True).assign(weight=weight, y=y[end], unit=lambda d: d.session_id)
    meta["ct_source"] = np.where(meta.has_ct, "conntrack", "pcap")
    ev = events[["session_id", "device_id", "t_start"]].sort_values("t_start")
    at = pd.merge_asof(meta[["session_id", "device_id", "sec"]].reset_index().sort_values("sec"), ev, left_on="sec", right_on="t_start", by=["session_id", "device_id"])
    meta["t_att"] = (at.sec - at.t_start).set_axis(at["index"]).sort_index()        # giây kể từ khi đợt tấn công bắt đầu, chỉ để đánh giá

    # train/val/test: phiên có conntrack từng giây; thêm máy quét ping (R1), vì không phiên nào khác có kiểu quét này
    main = (meta.has_ct | (meta.session_id.str.startswith("R1_") & (meta.y == CLASSES.index("scan")))).values
    meta["main"] = main
    splits, meta["fold"] = make_splits(meta, main)

    flat = {"old__idx": np.where(~main)[0].astype("int32")}
    for name, p in splits.items():
        flat |= {f"{name}__{k}": v.astype("int32") for k, v in p.items()}
        for tag, A in (("", X), ("ct_", X_ct)):
            train = A[p["train"]].reshape(-1, A.shape[-1])
            flat[f"{name}__{tag}mean"], flat[f"{name}__{tag}std"] = train.mean(0).astype("float32"), (train.std(0) + 1e-6).astype("float32")
    np.savez(FEAT / "splits.npz", **flat)
    np.savez_compressed(FEAT / "windows.npz", X=X, X_ct=X_ct, y=y[end].astype("int8"), weight=weight, feature_names=np.array(list(fa)),
                        ct_feature_names=np.array(list(fb)), classes=np.array(CLASSES))
    meta.drop(columns="y").to_parquet(FEAT / "windows_meta.parquet", index=False)
    print(f"Cửa sổ: X {X.shape}, X_ct {X_ct.shape}")
    print(meta.groupby(["main", "fold", "label"]).size().unstack(fill_value=0).to_string())
