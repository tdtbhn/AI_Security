"""Nhiễu thực tế cho chuỗi flood UDP theo giây (nhánh conntrack).

Dùng chung cho 3 notebook:
- data_processing:  tạo chuỗi flood nội suy từ tốc độ trung bình của conntrack
- train_model:      tăng cường dữ liệu (mỗi epoch một bản nhiễu khác)
- evaluate_model:   kiểm tra độ bền với nhiễu mạnh hơn

Ba hiện tượng được mô phỏng, đều trên số gói mỗi giây:
1. Dao động:  mỗi giây nhân với (1 + ε), ε ~ N(0, cv)
2. Mất gói:   với xác suất p_drop, giây đó mất 30–100% số gói (Wi-Fi rớt, hàng đợi tràn)
3. Nghẽn rồi xả: với xác suất p_stall, L giây liền chỉ đi qua 0–20% số gói, phần bị giữ
   được xả hết trong giây kế tiếp (tạo một xung lớn). Lệch thời điểm đọc conntrack cũng là
   một trường hợp nhỏ của hiện tượng này.
"""
import numpy as np

DATA = dict(cv=(0.02, 0.15), p_drop=0.03, p_stall=0.01, max_stall=5)       # khi tạo dữ liệu
AUGMENT = dict(cv=(0.01, 0.30), p_drop=(0.0, 0.08), p_stall=(0.0, 0.05), max_stall=5)  # khi train


def _pick(v, rng, n):
    return rng.uniform(*v, size=(n, 1)) if isinstance(v, tuple) else np.full((n, 1), v)


def flood_noise(x, rng, cv=0.1, p_drop=0.03, p_stall=0.01, max_stall=5):
    """x: mảng (n, T) số gói mỗi giây. Tham số dạng tuple (a, b) được bốc ngẫu nhiên cho từng dòng."""
    x = np.array(x, dtype=float, ndmin=2)
    n, T = x.shape
    x *= np.clip(rng.normal(1.0, _pick(cv, rng, n), x.shape), 0, None)

    drop = rng.random(x.shape) < _pick(p_drop, rng, n)
    x[drop] *= rng.uniform(0.0, 0.7, drop.sum())

    for r, t in zip(*np.where(rng.random(x.shape) < _pick(p_stall, rng, n))):
        e = min(t + rng.integers(1, max_stall + 1), T - 1)
        if e > t:
            held = x[r, t:e] * (1 - rng.uniform(0.0, 0.2))
            x[r, t:e] -= held
            x[r, e] += held.sum()
    return np.round(x)
