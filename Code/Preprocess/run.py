#!/usr/bin/env python3
"""Tiền xử lý toàn bộ dữ liệu: pcap + conntrack -> bộ đếm có nhãn -> cửa sổ cho model. Chạy: python3 run.py"""
import json
import os
import sys
import time
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime, timezone

import numpy as np
import pandas as pd

import clean
import conntrack
import counters
import labels
import pcap
import windows
from config import (CACHE, FEAT, GATEWAY_14_MAC, OUT, RAW, load_devices, load_exceptions, mac_str)

DEV = load_devices()
EXC = load_exceptions()
MAC_OF = {name: m for m, (name, _) in DEV.items()} | {"gateway_01": GATEWAY_14_MAC}
utc = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

# ------ Từng phiên ----------------------------------------------------------------------------------------------

def hidden_udp_attackers(d, manifest, ip_mac):
    """Phiên chỉ có conntrack đầu/cuối: máy nào có bắn UDP tới nạn nhân. Không biết bắn lúc nào nên bỏ máy đó cả phiên."""
    a, b = (conntrack.victim_talkers(d / f"conntrack_{w}.txt") for w in ("start", "end"))
    macs = {ip_mac.get(k[0]) for k, n in b.items() if n != a.get(k, 0)}
    if (manifest.get("attack_vector") or "").startswith("udp"):
        macs |= {MAC_OF.get(x["device_id"]) for x in manifest.get("attackers", [])}
        macs |= {ip_mac.get(k[0]) for k in a}
    return macs - {None}


def process(d):
    """Một phiên. Trả về (thông tin phiên, bộ đếm có nhãn, đợt tấn công, ngoại lệ đã xử lý)."""
    sid, kind, log = d.name, d.parent.parent.name.removeprefix("dataset_"), []
    note = lambda code, start=None, end=None, m=None, detail="": log.append(
        {"session_id": sid, "code": code, "device": DEV.get(m, (mac_str(m),))[0] if m else "all", "start": start, "end": end, "detail": detail})
    manifest = json.loads((d / "manifest.json").read_text()) if (d / "manifest.json").exists() else {}
    pk = pcap.read_pcap(d / "capture.pcap")
    t0, t1 = pk.t.iloc[0], pk.t.iloc[-1]
    first, last = int(t0), int(t1)

    # offload: mọi phiên phải giống lúc router chạy bình thường
    infra = clean.infra_macs(pk, kind == "dos")
    was_off = bool(clean.offload_was_off(pk, infra))
    if was_off:
        n = len(pk)
        pk_sim = clean.simulate_offload(pk)
        note("offload_tat", first, last, detail=f"giả lập offload bật: pcap giữ {len(pk_sim):,}/{n:,} gói, conntrack đồng bộ theo nhịp")
    else:
        pk_sim = pk
    for m in infra & set(pk.eth_src):
        note("may_ha_tang", first, last, m, "không phải thiết bị trong nhà: bỏ")
    out, inn, arp = clean.split_directions(pk_sim, infra)
    ip_mac = clean.ip_to_mac(out, arp)

    # conntrack
    has_ct, ct, covered = (d / "conntrack_snapshots.txt").exists(), None, None
    if has_ct:
        flows, snaps = conntrack.read_snapshots(d / "conntrack_snapshots.txt")
        ct, covered = conntrack.ct_counters(flows, snaps, was_off)
        ct = ct.reset_index()
        ct["mac"] = ct.ip.map(ip_mac)
        ct = ct.dropna(subset=["mac"]).astype({"mac": "int64"}).drop(columns="ip").groupby(["mac", "sec"]).sum()

    cnt = counters.count_per_second(out, inn, arp, ct if has_ct else counters.ct_from_pcap(out, inn), last)
    sec = cnt.index.get_level_values("sec").values
    macs = cnt.index.get_level_values("mac").values

    # nhãn
    floods = labels.find_floods(out, ct) if kind == "dos" else []
    scan = labels.find_scans(sid, out, arp, MAC_OF.get)
    hidden = hidden_udp_attackers(d, manifest, ip_mac) if kind == "dos" and not has_ct else set()
    for m in hidden:
        note("udp_khong_do_duoc", first, last, m, "flood UDP đã offload, không có conntrack từng giây: ignore cả phiên")
    cnt["label"] = labels.label_seconds(cnt, out, inn, ct, floods, scan, hidden, sid, MAC_OF.get)

    # thiết bị vắng mặt, mất dữ liệu, ngoại lệ ghi tay
    dev_type = lambda m: DEV.get(m, ("", "unknown"))[1]
    cnt["absent"] = False
    for m, a, b, why in clean.absences(pk, set(macs), ip_mac, dev_type):
        note("vang_mat", a, b, m, why)
        cnt.loc[(macs == m) & (sec >= a) & (sec <= b), ["absent", "label"]] = [True, "ignore"]
    cnt["ok_pcap"] = (sec > first) & (sec < last)                       # giây đầu và giây cuối không trọn
    for a, b in clean.dead_seconds(pk):
        note("pcap_mat", a, b, detail="cả mạng không có gói nào")
        cnt.loc[(sec >= a) & (sec <= b), "ok_pcap"] = False
    cnt["ok_ct"] = np.isin(sec, covered) if has_ct else False
    if has_ct:
        inside = np.arange(first + 1, last)
        miss = inside[~np.isin(inside, covered)]
        for g in np.split(miss, np.where(np.diff(miss) > 1)[0] + 1) if len(miss) else []:
            note("conntrack_thieu", int(g[0]), int(g[-1]), detail="3 bản chụp đầu, bản chụp hở hoặc bị cắt")
    for e in EXC["pcap_lost"]:
        if e["session"] == sid:
            note("pcap_mat", first + e["start"], first + e["end"], detail=e["why"])
            cnt.loc[(sec >= first + e["start"]) & (sec <= first + e["end"]), "ok_pcap"] = False
    for e in EXC["ignore"]:
        if e["session"] == sid:
            a, b = (first + e["start"], first + e["end"]) if e["start"] is not None else (first, last)
            note("ghi_tay", a, b, MAC_OF[e["device"]], e["why"])
            cnt.loc[(macs == MAC_OF[e["device"]]) & (sec >= a) & (sec <= b), "label"] = "ignore"

    events = [{"session_id": sid, "mac": m, "vector": c, "source": src, "t_start": a, "t_end": b, "rate_pps": r} for m, c, a, b, r, src in floods]
    if scan and len(scan[2]):
        for a, b in scan[1]:
            h = scan[2][(scan[2] >= a) & (scan[2] <= b)]
            if len(h):
                events.append({"session_id": sid, "mac": scan[0], "vector": "scan", "source": "pcap", "t_start": int(h[0]), "t_end": int(h[-1]), "rate_pps": np.nan})
    info = {"session_id": sid, "set": kind, "has_ct": has_ct, "offload_simulated": was_off, "start_utc": utc(t0), "end_utc": utc(t1),
            "duration_s": round(float(t1 - t0), 1), "n_packets": len(pk), "ct_coverage": round(len(covered) / float(t1 - t0), 4) if has_ct else np.nan}
    cnt = cnt.reset_index()
    cnt.insert(0, "session_id", sid)
    cnt["t_rel"] = cnt.sec - first
    return info, cnt, events, log


def cached(d):
    """Chạy một phiên, hoặc lấy lại kết quả cũ nếu dữ liệu và code không đổi."""
    out = CACHE / f"{d.name}.pkl"
    here = os.path.dirname(os.path.abspath(__file__))
    code = [os.path.join(here, f) for f in ("config.py", "pcap.py", "conntrack.py", "clean.py", "counters.py", "labels.py", "run.py", "ngoai_le.json")]
    newest = max(os.path.getmtime(f) for f in [*code, *(str(p) for p in d.iterdir())])
    if not out.exists() or out.stat().st_mtime < newest:
        tmp = out.with_suffix(".tmp")
        pd.to_pickle(process(d), tmp)
        tmp.rename(out)
    return out

# ------ Cả bộ dữ liệu ---------------------------------------------------------------------------------------------

def main():
    for p in (OUT, CACHE, FEAT):
        p.mkdir(parents=True, exist_ok=True)
    dirs = sorted(RAW.glob("*/*/sessions/*/"), key=lambda d: -sum(f.stat().st_size for f in d.glob("c*.*")))
    todo = [d for d in dirs if d.name not in EXC["drop"]]
    workers = min(int(os.environ.get("WORKERS", 4)), os.cpu_count())
    t, files, failed = time.time(), {}, []
    with ProcessPoolExecutor(workers) as ex:
        jobs = {ex.submit(cached, d): d.name for d in todo}
        for k, j in enumerate(as_completed(jobs), 1):
            try:
                files[jobs[j]] = j.result()
            except Exception:
                failed.append(jobs[j])
                traceback.print_exc()
            if k % 20 == 0 or k == len(jobs):
                print(f"{k}/{len(jobs)} phiên, {time.time() - t:.0f} giây", flush=True)
    if failed:
        sys.exit("LỖI ở: " + ", ".join(failed))

    parts = [pd.read_pickle(files[d.name]) for d in sorted(todo, key=lambda d: d.name)]
    sessions = pd.DataFrame([p[0] for p in parts])
    cnt = pd.concat([p[1] for p in parts], ignore_index=True)
    events = pd.DataFrame([e for p in parts for e in p[2]])
    log = pd.DataFrame([e for p in parts for e in p[3]] + [{"session_id": s, "code": "bo_phien", "device": "all", "detail": w} for s, w in EXC["drop"].items()])

    name = lambda m: DEV.get(m, ("unknown_" + f"{m:012x}"[-6:], "unknown"))
    devices = pd.DataFrame([{"mac": m, "device_id": name(m)[0], "type": name(m)[1]} for m in sorted(set(cnt.mac) | set(DEV))])
    devices["device_group"] = np.where(devices.type == "gateway", "gateway", devices.device_id)
    cnt = cnt.merge(devices, on="mac", how="left").merge(sessions[["session_id", "set", "has_ct"]], on="session_id", how="left")
    events = events.merge(devices[["mac", "device_id"]], on="mac", how="left")
    for df in (cnt, events, devices):
        df["mac"] = df.mac.map(mac_str) if len(df) < 10_000 else df.mac.map({m: mac_str(m) for m in df.mac.unique()})
    devices.to_csv(OUT / "devices.csv", index=False)
    sessions.to_csv(OUT / "sessions_clean.csv", index=False)
    events.to_csv(OUT / "attack_events.csv", index=False)
    log.to_csv(OUT / "exceptions.csv", index=False)
    cnt.to_parquet(OUT / "counters_device_second.parquet", index=False)
    print(cnt.groupby(["has_ct", "label"]).size().unstack(fill_value=0).to_string())
    windows.build(cnt, events)
    print(f"Xong sau {time.time() - t:.0f} giây. Kết quả: {OUT}")


if __name__ == "__main__":
    main()
