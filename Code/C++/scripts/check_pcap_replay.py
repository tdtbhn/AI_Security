"""Phát lại capture.pcap gốc qua iot_guard (C++) rồi so với kết quả của các notebook Python.

So 3 tầng, chỉ trên các (thiết bị, giây) mà notebook có:
  1. Bộ đếm theo giây  <-> counters_device_second.parquet        (data_processing.ipynb)
  2. 20 đặc trưng      <-> features/features_device_second.parquet (feature_extraction.ipynb)
  3. Xác suất dự đoán  <-> Python TFLite chạy trên windows.npz      (cùng file .tflite)

Các cột ct_* của dòng ct_synthetic = 1 (flood UDP nội suy, không có trong pcap) bị loại khỏi phép so.

Chạy:  python scripts/check_pcap_replay.py [--sessions A3_dos_syn_gateway_rep1_2026-12-14 ...] [--model ...]
"""
import argparse
import subprocess
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent.parent
ROOT = next(p for p in [HERE, *HERE.parents] if (p / "Data/After_Process/smarthome_v1").exists())
DATA = ROOT / "Data/After_Process/smarthome_v1"
RAW = ROOT / "Data/Raw/Data_SmartHome"

# Hằng số giống data_processing.ipynb
ROUTER_MAC = "a4:f4:c2:0b:93:05"
RPI_MAC = "dc:a6:32:c8:be:fe"
VICTIM_HOST_MAC = "50:bb:b5:e9:ae:30"

DEFAULT_SESSIONS = [
    "A3_dos_syn_gateway_rep1_2026-12-14",   # SYN flood (holdout test)
    "A2_dos_icmp_gateway_rep1_2026-12-14",  # ICMP flood (holdout test)
    "A4_ddos_udp_rep1_2026-12-07",          # UDP flood (nhánh B nội suy: chỉ so phần pcap)
    "CL6_configchange_rep2_2026-12-03",     # bình thường (holdout test)
]
COUNTERS = ["pkts_out", "bytes_out", "syn_out", "rst_out", "icmp_echo_out", "udp_out", "new_flows_out", "n_dst_ip",
            "top1_dst_pkts", "pkts_in", "synack_in", "icmp_reply_in", "udp_in"]
CT_COUNTERS = ["ct_udp_unrep_pkts", "ct_udp_unrep_flows", "ct_udp_top1_pkts", "ct_udp_new_flows"]


def session_dir(sid):
    for kind in ["dataset_dos", "dataset_normal"]:
        p = RAW / kind / "sessions" / sid
        if p.exists():
            return p, kind == "dataset_dos"
    raise FileNotFoundError(sid)


def run_replay(exe, model, sid, tmp):
    path, is_dos = session_dir(sid)
    not_dev = [ROUTER_MAC, RPI_MAC] + ([VICTIM_HOST_MAC] if is_dos else [])
    cnt_csv, pred_csv = Path(tmp) / f"{sid}_counters.csv", Path(tmp) / f"{sid}_pred.csv"
    cmd = [str(exe), "--model", str(model), "-r", str(path / "capture.pcap"), "--drop-mac", RPI_MAC,
           "--flow-state-ttl", "1e12", "--device-idle", "1000000000",   # notebook không bao giờ quên trạng thái
           "--dump-counters", str(cnt_csv), "--dump-pred", str(pred_csv), "--quiet"]
    for m in not_dev:
        cmd += ["--not-device", m]
    r = subprocess.run(cmd, capture_output=True, text=True)
    print("   ", r.stderr.strip().replace("\n", "\n    "))
    r.check_returncode()
    return pd.read_csv(cnt_csv), pd.read_csv(pred_csv)


def python_probs(model, Xa, Xb):
    import tensorflow as tf
    it = tf.lite.Interpreter(model_path=str(model), num_threads=8)
    ins, out = it.get_input_details(), it.get_output_details()[0]
    for t in ins:
        it.resize_tensor_input(t["index"], [len(Xa), *t["shape"][1:]])
    it.allocate_tensors()
    for t in ins:
        it.set_tensor(t["index"], Xa if t["shape"][-1] == Xa.shape[-1] else Xb)
    it.invoke()
    return it.get_tensor(out["index"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", nargs="*", default=DEFAULT_SESSIONS)
    ap.add_argument("--model", default=str(HERE / "Model/holdout_int8.tflite"))
    ap.add_argument("--bin", default=str(HERE / "build/bin"), help="thư mục chứa chương trình đã build")
    a = ap.parse_args()

    cnt_py = pd.read_parquet(DATA / "counters_device_second.parquet")
    feat_py = pd.read_parquet(DATA / "features/features_device_second.parquet")
    d = np.load(DATA / "features/windows.npz")
    meta = pd.read_parquet(DATA / "features/windows_meta.parquet")
    FEATS = list(d["feature_names"]) + list(d["ct_feature_names"])
    exe = Path(a.bin) / "iot_guard"

    summary = []
    with tempfile.TemporaryDirectory() as tmp:
        for sid in a.sessions:
            print(f"\n== {sid}")
            cc, pc = run_replay(exe, a.model, sid, tmp)
            py = cnt_py[cnt_py.session_id == sid]
            m = py.merge(cc, on=["mac", "sec"], how="left", suffixes=("", "_cpp"), indicator=True)
            missing = (m._merge != "both").sum()
            m = m[m._merge == "both"]
            real_ct = m.ct_synthetic == 0
            row = {"phiên": sid, "dòng Python": len(py), "thiếu ở C++": int(missing)}

            # 1. Bộ đếm
            bad, any_bad = {}, np.zeros(len(m), dtype=bool)
            for c in COUNTERS + CT_COUNTERS:
                diff = (m[c] != m[c + "_cpp"]).values
                if c in CT_COUNTERS:
                    diff &= real_ct.values
                any_bad |= diff
                if diff.any():
                    bad[c] = int(diff.sum())
            row["bộ đếm khớp hoàn toàn"] = f"{len(m) - any_bad.sum()}/{len(m)}"
            if bad:
                print("    Cột lệch (số dòng):", bad)

            # 2. Đặc trưng
            fp = feat_py[feat_py.session_id == sid][["device_id", "sec"] + FEATS]
            dev = py[["device_id", "mac"]].drop_duplicates()
            fm = fp.merge(dev, on="device_id").merge(cc[["mac", "sec"] + ["f_" + f for f in FEATS]], on=["mac", "sec"], how="inner")
            fm = fm.merge(py[["mac", "sec", "ct_synthetic"]], on=["mac", "sec"])
            err = 0.0
            for f in FEATS:
                sel = (fm.ct_synthetic == 0) if f.startswith("ct_") else slice(None)
                err = max(err, float(np.abs(fm.loc[sel, f].values - fm.loc[sel, "f_" + f].values).max()))
            row["|Δ đặc trưng| lớn nhất"] = f"{err:.1e}"

            # 3. Dự đoán, trên các cửa sổ notebook có và không dính flood UDP nội suy
            wi = np.where((meta.session_id == sid).values & (meta.ct_synthetic == 0).values)[0]
            if len(wi):
                p_py = python_probs(a.model, d["X"][wi], d["X_ct"][wi])
                w = meta.iloc[wi][["device_id", "sec"]].merge(dev, on="device_id", how="left")
                w["i"] = np.arange(len(wi))
                wm = w.merge(pc, on=["mac", "sec"], how="inner")
                pc_prob = wm[["p_normal", "p_syn", "p_icmp", "p_udp"]].values
                pp = p_py[wm.i.values]
                row["cửa sổ so được"] = f"{len(wm)}/{len(wi)}"
                row["|Δp| lớn nhất"] = f"{np.abs(pc_prob - pp).max():.1e}"
                row["cùng argmax"] = f"{(pc_prob.argmax(1) == pp.argmax(1)).mean():.6f}"
                lab = d["y"][wi][wm.i.values]
                row["nhãn tấn công / C++ bắt được"] = f"{int((lab > 0).sum())}/{int(((lab > 0) & (pc_prob.argmax(1) == lab)).sum())}"
            summary.append(row)

    print()
    print(pd.DataFrame(summary).set_index("phiên").T.to_string())


if __name__ == "__main__":
    main()
