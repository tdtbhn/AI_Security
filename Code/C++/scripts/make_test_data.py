"""Tạo thư mục Data/ (dữ liệu kiểm thử cho bản C++) từ dataset gốc và kết quả Python.

Data/sessions/<phiên>/      pcap + conntrack + manifest của 4 phiên thuộc holdout test
                            (mô hình chưa thấy khi train): SYN, ICMP, UDP, bình thường
Data/windows/holdout_sample.bin            cửa sổ mẫu lấy từ holdout test (định dạng của model_check)
Data/windows/holdout_sample_int8.bin       xác suất Python TFLite int8 trên các cửa sổ đó   (float32 [n][4])
Data/windows/holdout_sample_float32.bin    xác suất Keras float32 trên các cửa sổ đó        (float32 [n][4])
Data/windows/holdout_sample_labels.bin     nhãn thật (int32 [n])

Chạy:  python scripts/make_test_data.py [--per-class 1000]
"""
import argparse
import shutil
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent.parent
ROOT = next(p for p in [HERE, *HERE.parents] if (p / "Data/After_Process/smarthome_v1").exists())
DATA = ROOT / "Data/After_Process/smarthome_v1"
RAW = ROOT / "Data/Raw/Data_SmartHome"
OUT = HERE / "Data"

SESSIONS = [
    "dataset_dos/sessions/A3_dos_syn_gateway_rep1_2026-12-14",       # SYN flood
    "dataset_dos/sessions/A2_dos_icmp_gateway_rep1_2026-12-14",      # ICMP flood
    "dataset_dos/sessions/A4_ddos_udp_rep1_2026-12-07",              # UDP flood (chỉ thấy qua conntrack)
    "dataset_normal/sessions/CL6_configchange_rep2_2026-12-03",      # bình thường
]
FILES = ["capture.pcap", "conntrack_start.txt", "conntrack_end.txt", "manifest.json"]


def export_windows(path, Xa, Xb):
    with open(path, "wb") as f:
        np.array([len(Xa), *Xa.shape[1:], *Xb.shape[1:]], dtype="int32").tofile(f)
        np.ascontiguousarray(Xa, dtype="float32").tofile(f)
        np.ascontiguousarray(Xb, dtype="float32").tofile(f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=1000, help="số cửa sổ mẫu mỗi lớp")
    a = ap.parse_args()

    for s in SESSIONS:
        dst = OUT / "sessions" / Path(s).name
        dst.mkdir(parents=True, exist_ok=True)
        for f in FILES:
            shutil.copy2(RAW / s / f, dst / f)
        print(f"{dst.relative_to(HERE)}: {sum((dst / f).stat().st_size for f in FILES) / 1e6:.1f} MB")

    d = np.load(DATA / "features/windows.npz")
    pred_f = np.load(DATA / "models/pred_holdout.npz")
    pred_q = np.load(DATA / "models/int8/pred_holdout.npz")
    idx = pred_f["idx"]
    assert np.array_equal(idx, pred_q["idx"])
    y = d["y"][idx].astype("int32")

    rng = np.random.default_rng(0)
    pos = np.sort(np.concatenate([
        rng.choice(np.flatnonzero(y == c), min(a.per_class, int((y == c).sum())), replace=False) for c in range(4)]))
    w = OUT / "windows"
    w.mkdir(parents=True, exist_ok=True)
    export_windows(w / "holdout_sample.bin", d["X"][idx[pos]], d["X_ct"][idx[pos]])
    pred_q["prob"][pos].astype("float32").tofile(w / "holdout_sample_int8.bin")
    pred_f["prob"][pos].astype("float32").tofile(w / "holdout_sample_float32.bin")
    y[pos].tofile(w / "holdout_sample_labels.bin")
    print(f"{w.relative_to(HERE)}: {len(pos)} cửa sổ, số mỗi lớp {np.bincount(y[pos], minlength=4).tolist()}")


if __name__ == "__main__":
    main()
