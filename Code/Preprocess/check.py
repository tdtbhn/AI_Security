#!/usr/bin/env python3
"""Kiểm tra kết quả của run.py. Chạy: python3 check.py. Thoát mã 1 nếu có lỗi.

tham_chieu.json là khoảng tấn công của 143 phiên do người đánh giá đo riêng, không dùng trong pipeline.
"""
import json
import sys

import numpy as np
import pandas as pd

from config import CLASSES, FEAT, HERE, OUT, T, T_CT

errors = []

def check(name, ok, detail=""):
    print(("ĐẠT  " if ok else "LỖI  ") + name + (f": {detail}" if detail else ""))
    if not ok:
        errors.append(name)

# ------ Bộ đếm và nhãn --------------------------------------------------------------------------------------------

def check_labels(cnt, sessions):
    ref = json.loads((HERE / "tham_chieu.json").read_text())
    check("đủ phiên", len(sessions) == len(ref) - 2, f"{len(sessions)} phiên")
    check("không có dòng trùng", not cnt.duplicated(["session_id", "mac", "sec"]).any())
    check("phiên normal không có nhãn tấn công", set(cnt[cnt.set == "normal"].label) <= {"normal", "ignore"})
    check("nhãn udp chỉ ở phiên có conntrack", cnt[cnt.label == "udp"].has_ct.all())
    check("máy vắng mặt không được gán nhãn", (cnt[cnt.absent].label == "ignore").all())

    # đối chiếu với nhãn đo riêng: giây mà hai bên cùng khẳng định thì phải cùng lớp
    rows, by = [], dict(tuple(cnt.groupby("session_id")))
    for sid, r in ref.items():
        if sid not in by:
            continue
        c = by[sid]
        want = pd.Series("normal", index=c.index)
        for m, cls, a, b in r["labels"]:
            want[(c.mac == m) & c.sec.between(a, b)] = "ignore" if cls == "bruteforce" else cls
        attack = want.isin(CLASSES[1:])
        rows.append({"session_id": sid, "tham_chieu": attack.sum(), "pipeline": c.label.isin(CLASSES[1:]).sum(),
                     "chung": (attack & (want == c.label)).sum(),
                     "tan_cong_thanh_normal": (attack & (c.label == "normal")).sum(),
                     "normal_thanh_tan_cong": ((want == "normal") & c.label.isin(CLASSES[1:])).sum(),
                     "sai_lop": (attack & c.label.isin(CLASSES[1:]) & (want != c.label)).sum()})
    d = pd.DataFrame(rows).set_index("session_id")
    check("không giây tấn công nào thành normal", d.tan_cong_thanh_normal.sum() == 0, f"{d.tan_cong_thanh_normal.sum()} giây")
    check("không giây nào sai lớp", d.sai_lop.sum() == 0, f"{d.sai_lop.sum()} giây")
    extra = d.normal_thanh_tan_cong.sum() / max(d.pipeline.sum(), 1)
    check("tấn công thừa dưới 1%", extra < 0.01, f"{extra:.2%}")
    kept = d.chung.sum() / d.tham_chieu.sum()
    check("giữ trên 90% giây tấn công", kept > 0.9, f"{kept:.1%}")
    bad = d[(d.tan_cong_thanh_normal > 0) | (d.sai_lop > 0) | (d.normal_thanh_tan_cong > 15) | (d.chung < 0.8 * d.tham_chieu)]
    if len(bad):
        print(bad.to_string())


def check_offload(cnt, sessions):
    """Điều kiện chuẩn là offload bật: phiên giả lập phải trông giống phiên offload bật thật."""
    off = set(sessions[sessions.offload_simulated].session_id)
    x = cnt[cnt.has_ct & (cnt.type == "camera") & (cnt.ct_udp_out_pkts >= 20)]
    see = lambda d: d.udp_out.sum() / d.ct_udp_out_pkts.sum()
    a, b = see(x[x.session_id.isin(off)]), see(x[~x.session_id.isin(off)])
    check("pcap chỉ thấy phần nhỏ luồng UDP lớn của camera", max(a, b) < 0.1, f"giả lập {a:.2%}, offload bật thật {b:.2%}")
    u = cnt[cnt.label == "udp"]
    r = u.groupby(u.session_id.isin(off)).udp_out.mean()
    check("lúc UDP flood, pcap gần như không thấy gói UDP", r.max() < 5, ", ".join(f"{'giả lập' if k else 'thật'} {v:.2f} gói/giây" for k, v in r.items()))

# ------ Cửa sổ và chia tập ------------------------------------------------------------------------------------------

def check_windows():
    w, s = np.load(FEAT / "windows.npz"), np.load(FEAT / "splits.npz")
    meta = pd.read_parquet(FEAT / "windows_meta.parquet")
    X, X_ct, y = w["X"], w["X_ct"], w["y"]
    check("kích thước", X.shape[1:] == (T, 20) and X_ct.shape[1:] == (T_CT, 7) and len(X) == len(meta) == len(y), f"X {X.shape}, X_ct {X_ct.shape}")
    check("không có NaN hay vô cực", bool(np.isfinite(X).all() and np.isfinite(X_ct).all()))
    check("nhãn khớp meta", (meta.label.values == np.array(CLASSES)[y]).all())
    for name in sorted({k.split("__")[0] for k in s.files} - {"old"}):
        parts = {p: s[f"{name}__{p}"] for p in ("train", "val", "test") if f"{name}__{p}" in s.files}
        col = "device_group" if name.startswith("lodo") else "session_id"
        groups = [set(meta[col].values[i]) for i in parts.values()]
        shared = set.intersection(*groups[:2]) | (groups[0] & groups[-1])
        lack = [f"{p} thiếu {c}" for p, i in parts.items() for k, c in enumerate(CLASSES) if not name.startswith("lodo") and (y[i] == k).sum() == 0]
        check(f"chia tập {name}", not shared and not lack, " ".join(f"{p}={len(i):,}" for p, i in parts.items()) + (f" CHUNG {shared}" if shared else "") + " ".join(lack))


def main():
    cnt = pd.read_parquet(OUT / "counters_device_second.parquet")
    sessions = pd.read_csv(OUT / "sessions_clean.csv")
    check_labels(cnt, sessions)
    check_offload(cnt, sessions)
    check_windows()
    print(f"\n{len(errors)} lỗi" if errors else "\nMọi kiểm tra đều đạt")
    sys.exit(bool(errors))


if __name__ == "__main__":
    main()
