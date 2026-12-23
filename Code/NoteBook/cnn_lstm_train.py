"""Train CNN-LSTM và TCN trong cùng một điều kiện, để so sánh hai kiến trúc. Dùng trong cnn_lstm.ipynb.

Dữ liệu, tăng cường, trọng số lớp, cách chọn epoch: giống hệt train_model.ipynb. Chỉ khác hàm nhánh.
Mỗi lần train là một tiến trình riêng, nên chạy được nhiều lần train cùng lúc:

    python cnn_lstm_train.py --all                                         # mọi lần train còn thiếu
    python cnn_lstm_train.py --arch cnn_lstm --split holdout --seed 43     # một lần train

Kết quả nằm trong Data/After_Process/smarthome_v3/models_cnn_lstm/ (<tên> = <arch>_<split>_s<seed>):
    <tên>.keras, <tên>.npz (dự đoán), <tên>.csv (loss, F1 val), log/<tên>.log
    riêng holdout có thêm <tên>_float32.tflite, <tên>_int8.tflite
"""
import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SRC = ROOT / "Data/After_Process/smarthome_v3"
FEAT, OUT = SRC / "features", SRC / "models_cnn_lstm"

SEEDS = [42, 43, 44]
SPLITS = ["cv0", "cv1", "cv2", "cv3", "lodo_camera_02", "lodo_camera_04", "lodo_camera_05", "lodo_camera_06", "lodo_gateway"]
# TCN seed 42 và các cách chia của TCN đã có sẵn trong smarthome_v3/models (train_model.ipynb)
JOBS = ([("cnn_lstm", "holdout", s) for s in SEEDS] + [("tcn", "holdout", s) for s in SEEDS[1:]]
        + [("cnn_lstm", s, 42) for s in SPLITS])
N_PARALLEL, N_THREADS = 7, 12          # 7 x 12 = 84 luồng, mỗi tiến trình khoảng 5 GB RAM

BATCH, LR, FILTERS, LSTM_UNITS = 256, 3e-4, 32, 32
MAX_EPOCHS, PATIENCE, SPLIT_EPOCHS, P_ONSET = 40, 5, 10, 0.4
N_CALIB_PER_CLASS = 500


# ---------------------------------------------------------------- mô hình
def tcn_branch(x, name):
    from keras import layers
    for d in {"A": [1, 2, 4], "B": [1, 2, 4, 8]}[name]:
        h = layers.Conv1D(FILTERS, 3, padding="causal", dilation_rate=d, name=f"{name}_conv{d}")(x)
        h = layers.LayerNormalization(name=f"{name}_ln{d}")(h)
        h = layers.Activation("relu")(h)
        h = layers.SpatialDropout1D(0.1)(h)
        skip = x if x.shape[-1] == FILTERS else layers.Conv1D(FILTERS, 1, name=f"{name}_skip")(x)
        x = layers.Add()([h, skip])
    x = layers.Cropping1D((x.shape[1] - 1, 0))(x)
    return layers.Flatten()(x)


def cnn_lstm_branch(x, name):
    from keras import layers
    for k in [1, 2]:
        x = layers.Conv1D(FILTERS, 3, padding="causal", use_bias=False, name=f"{name}_conv{k}")(x)
        x = layers.BatchNormalization(name=f"{name}_bn{k}")(x)           # gộp được vào Conv khi chuyển sang TFLite
        x = layers.Activation("relu")(x)
    x = layers.SpatialDropout1D(0.1)(x)
    # unroll=True: LSTM thành các phép tính cơ bản. Bản mặc định (vòng lặp) không chuyển được sang TFLite thuần
    return layers.LSTM(LSTM_UNITS, unroll=True, name=f"{name}_lstm")(x)


def build_model(arch, shape_a, shape_b, n_classes, mean, std, ct_mean, ct_std):
    import keras
    from keras import layers
    branch = {"tcn": tcn_branch, "cnn_lstm": cnn_lstm_branch}[arch]
    in_a = keras.Input(shape_a, name="pcap")
    in_b = keras.Input(shape_b, name="conntrack")
    a = layers.Normalization(mean=mean, variance=std ** 2, name="norm_pcap")(in_a)
    b = layers.Normalization(mean=ct_mean, variance=ct_std ** 2, name="norm_conntrack")(in_b)
    h = layers.Concatenate()([branch(a, "A"), branch(b, "B")])
    h = layers.Dropout(0.2)(layers.Dense(32, activation="relu")(h))
    out = layers.Dense(n_classes, activation="softmax", name="prob")(h)
    model = keras.Model([in_a, in_b], out, name=arch)
    model.compile(keras.optimizers.Adam(LR), "sparse_categorical_crossentropy")
    return model


# ---------------------------------------------------------------- TFLite
def tflite_predict(path, Xa, Xb, n_classes, threads, batch=4096):
    import numpy as np
    import tensorflow as tf
    it = tf.lite.Interpreter(model_path=str(path), num_threads=threads)
    ins, out = it.get_input_details(), it.get_output_details()[0]
    prob, size = np.empty((len(Xa), n_classes), dtype="float32"), None
    for s in range(0, len(Xa), batch):
        a, b = Xa[s:s + batch], Xb[s:s + batch]
        if len(a) != size:
            for t in ins:
                it.resize_tensor_input(t["index"], [len(a), *t["shape"][1:]])
            it.allocate_tensors()
            size = len(a)
        for t in ins:
            it.set_tensor(t["index"], a if t["shape"][-1] == Xa.shape[-1] else b)
        it.invoke()
        prob[s:s + len(a)] = it.get_tensor(out["index"])
    return prob


# ---------------------------------------------------------------- một lần train
def run_job(arch, split, seed, out, max_epochs, threads):
    os.environ.update(OMP_NUM_THREADS=str(threads), TF_CPP_MIN_LOG_LEVEL="3", CUDA_VISIBLE_DEVICES="")
    import warnings
    warnings.filterwarnings("ignore")
    import numpy as np
    import pandas as pd
    import tensorflow as tf
    tf.config.threading.set_intra_op_parallelism_threads(threads)
    tf.config.threading.set_inter_op_parallelism_threads(2)
    import keras
    from sklearn.metrics import f1_score
    sys.path.insert(0, str(HERE))
    import flood_augment as fa

    d = np.load(FEAT / "windows.npz")
    X, X_ct, y = d["X"], d["X_ct"], d["y"].astype("int64")
    classes, features = list(d["classes"]), list(d["feature_names"])
    splits = np.load(FEAT / "splits.npz")
    tr, te = splits[f"{split}__train"], splits[f"{split}__test"]
    val = splits["holdout__val"] if split == "holdout" else None

    def augment(idx, pool, rng):
        normal = pool[y[pool] == 0]
        return fa.augment(X[idx], X_ct[idx], y[idx], X[normal], X_ct[normal], X_ct[fa.stream_windows(X_ct, y, pool)],
                          rng, features, P_ONSET)

    keras.utils.set_random_seed(seed)
    model = build_model(arch, X.shape[1:], X_ct.shape[1:], len(classes), *[splits[f"{split}__{k}"] for k in ["mean", "std", "ct_mean", "ct_std"]])
    n = np.bincount(y[tr], minlength=len(classes))
    w = ((n[0] / n) ** 0.5).astype("float32")[y[tr]]
    Xa_tr, Xb_tr, y_tr = X[tr], X_ct[tr], y[tr]
    rows = np.where(y_tr > 0)[0]
    if val is not None:
        att = val[y[val] > 0]
        # bản biến đổi của val dùng seed cố định, để mọi lần train được chọn epoch trên cùng một tập
        Xa_h, Xb_h = augment(att, val, np.random.default_rng(43))
        Xa_v, Xb_v, y_v = np.concatenate([X[val], Xa_h]), np.concatenate([X_ct[val], Xb_h]), np.r_[y[val], y[att]]
    rng = np.random.default_rng(seed)
    hist, best, best_ep, best_w = [], -1.0, 0, None
    for ep in range(1, (max_epochs if val is not None else min(max_epochs, SPLIT_EPOCHS)) + 1):
        t0 = time.time()
        Xa_tr[rows], Xb_tr[rows] = augment(tr[rows], tr, rng)
        row = {"epoch": ep, "loss": model.fit([Xa_tr, Xb_tr], y_tr, sample_weight=w, batch_size=BATCH, epochs=1, verbose=0).history["loss"][0]}
        if val is not None:
            p = model.predict([Xa_v, Xb_v], batch_size=8192, verbose=0).argmax(1)
            row["val_macro_f1"] = f1_score(y_v, p, average="macro")
            row |= {f"val_f1_{c}": v for c, v in zip(classes, f1_score(y_v, p, average=None, labels=range(len(classes))))}
            if row["val_macro_f1"] > best:
                best, best_ep, best_w = row["val_macro_f1"], ep, model.get_weights()
        hist.append(row)
        print(" ".join(f"{k} {v:.4f}" if isinstance(v, float) else f"{k} {v}" for k, v in row.items()), f"({time.time() - t0:.0f}s)", flush=True)
        if val is not None and ep - best_ep >= PATIENCE:
            break
    if best_w is not None:
        model.set_weights(best_w)

    name = f"{arch}_{split}_s{seed}"
    model.save(out / f"{name}.keras")
    pd.DataFrame(hist).to_csv(out / f"{name}.csv", index=False)
    # dự đoán từng khối 100.000 cửa sổ, vì tập old có hơn 1 triệu cửa sổ, chép một lần sẽ tốn nhiều RAM
    chunks = lambda idx: np.split(idx, range(100_000, len(idx), 100_000))
    predict = lambda idx: np.concatenate([model.predict([X[i], X_ct[i]], batch_size=8192, verbose=0) for i in chunks(idx)]).astype("float32")
    res = {"idx": te, "prob": predict(te)}
    if split == "holdout":
        old = splits["old__idx"]
        res |= {"old_idx": old, "old_prob": predict(old), "best_epoch": best_ep, "best_val": best}
        # hiệu chỉnh int8 giống quantize_model.ipynb: 500 cửa sổ có traffic mỗi lớp, lấy từ tập train
        crng = np.random.default_rng(42)
        active = np.abs(X[tr]).sum((1, 2)) + np.abs(X_ct[tr]).sum((1, 2)) > 0
        calib = np.concatenate([crng.choice(pool, min(N_CALIB_PER_CLASS, len(pool)), replace=False)
                                for pool in (tr[(y[tr] == k) & active] for k in range(len(classes)))])
        for kind in ["float32", "int8"]:
            conv = tf.lite.TFLiteConverter.from_keras_model(model)
            if kind == "int8":
                conv.optimizations = [tf.lite.Optimize.DEFAULT]
                conv.representative_dataset = lambda: ([X[i:i + 1], X_ct[i:i + 1]] for i in calib)
                conv.target_spec.supported_ops = [tf.lite.OpsSet.TFLITE_BUILTINS_INT8]
            (out / f"{name}_{kind}.tflite").write_bytes(conv.convert())
        for key, idx in [("prob_int8", te), ("old_prob_int8", old)]:
            res[key] = np.concatenate([tflite_predict(out / f"{name}_int8.tflite", X[i], X_ct[i], len(classes), threads) for i in chunks(idx)])
    np.savez(out / f"{name}.npz", **res)          # ghi sau cùng: có file này nghĩa là lần train đã xong
    print("XONG", name, flush=True)


# ---------------------------------------------------------------- chạy nhiều lần train cùng lúc
def run_all(jobs=JOBS, out=OUT, n_parallel=N_PARALLEL, threads=N_THREADS):
    """Chạy các lần train chưa có kết quả. Báo lỗi nếu có lần train nào hỏng."""
    (out / "log").mkdir(parents=True, exist_ok=True)
    name = lambda j: f"{j[0]}_{j[1]}_s{j[2]}"
    todo = [j for j in jobs if not (out / f"{name(j)}.npz").exists()]
    print(f"{len(jobs) - len(todo)} lần train đã có kết quả, còn {len(todo)}", flush=True)
    running, failed, t0 = {}, [], time.time()
    while todo or running:
        while todo and len(running) < n_parallel:
            j = todo.pop(0)
            log = open(out / "log" / f"{name(j)}.log", "w")
            cmd = [sys.executable, "-u", str(HERE / "cnn_lstm_train.py"), "--arch", j[0], "--split", j[1], "--seed", str(j[2]),
                   "--threads", str(threads), "--out", str(out)]
            running[name(j)] = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        time.sleep(2)
        for k, p in list(running.items()):
            if p.poll() is not None:
                del running[k]
                failed += [k] if p.returncode else []
                print(f"{'LỖI ' if p.returncode else ''}{k:28s} {'hỏng, xem log' if p.returncode else 'xong'} ({time.time() - t0:.0f}s)", flush=True)
    if failed:
        raise RuntimeError(f"Các lần train bị lỗi: {', '.join(failed)}. Xem {out / 'log'}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--arch", choices=["cnn_lstm", "tcn"])
    ap.add_argument("--split", default="holdout")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--threads", type=int, default=N_THREADS)
    ap.add_argument("--max-epochs", type=int, default=MAX_EPOCHS)
    ap.add_argument("--out", type=Path, default=OUT)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    if a.all:
        run_all(out=a.out)
    else:
        run_job(a.arch, a.split, a.seed, a.out, a.max_epochs, a.threads)
