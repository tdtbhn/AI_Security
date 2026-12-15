"""So khớp TFLite C++ với Python trên cùng các cửa sổ.

1. Xuất cửa sổ của một tập (mặc định holdout test) ra file nhị phân cho model_check.
2. Chạy model_check (C++) với mô hình int8 và float32.
3. So với dự đoán đã lưu của Python:
     int8    <-> models/int8/pred_<split>.npz  (Python TFLite, quantize_model.ipynb)
     float32 <-> models/pred_<split>.npz       (Keras, train_model.ipynb)

Chạy:  python scripts/check_model.py [--split holdout] [--bin build/bin]
"""
import argparse
import subprocess
import tempfile
from pathlib import Path

import numpy as np
from sklearn.metrics import f1_score

HERE = Path(__file__).resolve().parent.parent
ROOT = next(p for p in [HERE, *HERE.parents] if (p / "Data/After_Process/smarthome_v1").exists())
DATA = ROOT / "Data/After_Process/smarthome_v1"


def export_windows(path, Xa, Xb):
    with open(path, "wb") as f:
        np.array([len(Xa), *Xa.shape[1:], *Xb.shape[1:]], dtype="int32").tofile(f)
        np.ascontiguousarray(Xa, dtype="float32").tofile(f)
        np.ascontiguousarray(Xb, dtype="float32").tofile(f)


def run_cpp(exe, model, win, n, threads):
    out = Path(win).with_suffix(f".{Path(model).stem}.bin")
    r = subprocess.run([str(exe), "--model", str(model), "--in", str(win), "--out", str(out), "--threads", str(threads)],
                       capture_output=True, text=True)
    print(r.stderr.strip())
    r.check_returncode()
    return np.fromfile(out, dtype="float32").reshape(n, -1)


def compare(name, p_cpp, p_py, y):
    d = np.abs(p_cpp - p_py)
    agree = (p_cpp.argmax(1) == p_py.argmax(1)).mean()
    f_cpp = f1_score(y, p_cpp.argmax(1), labels=[1, 2, 3], average="macro")
    f_py = f1_score(y, p_py.argmax(1), labels=[1, 2, 3], average="macro")
    print(f"{name:34s} |Δp| lớn nhất {d.max():.2e}, trung bình {d.mean():.2e}; cùng argmax {agree:.6f} "
          f"({int((p_cpp.argmax(1) != p_py.argmax(1)).sum())} cửa sổ khác); "
          f"macro-F1 3 lớp C++ {f_cpp:.6f} / Python {f_py:.6f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="holdout")
    ap.add_argument("--bin", default=str(HERE / "build/bin"), help="thư mục chứa chương trình đã build")
    ap.add_argument("--threads", type=int, default=8)
    a = ap.parse_args()

    d = np.load(DATA / "features/windows.npz")
    X, X_ct, y = d["X"], d["X_ct"], d["y"].astype(int)
    pred_f = np.load(DATA / f"models/pred_{a.split}.npz")
    pred_q = np.load(DATA / f"models/int8/pred_{a.split}.npz")
    idx = pred_f["idx"]
    assert np.array_equal(idx, pred_q["idx"])
    print(f"Tập {a.split}: {len(idx):,} cửa sổ")

    exe = Path(a.bin) / "model_check"
    with tempfile.TemporaryDirectory() as tmp:
        win = Path(tmp) / "windows.bin"
        export_windows(win, X[idx], X_ct[idx])
        # holdout dùng Model/ của bản C++; tập khác lấy từ thư mục kết quả quantize
        models = HERE / "Model" if (HERE / "Model" / f"{a.split}_int8.tflite").exists() else DATA / "models/int8"
        p_q = run_cpp(exe, models / f"{a.split}_int8.tflite", win, len(idx), a.threads)
        compare("C++ int8    vs Python TFLite int8", p_q, pred_q["prob"], y[idx])
        f32 = models / f"{a.split}_float32.tflite"
        if f32.exists():
            p_f = run_cpp(exe, f32, win, len(idx), a.threads)
            compare("C++ float32 vs Python Keras float32", p_f, pred_f["prob"], y[idx])
            compare("C++ int8    vs C++ float32", p_q, p_f, y[idx])


if __name__ == "__main__":
    main()
