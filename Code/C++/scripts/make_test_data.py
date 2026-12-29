"""Tạo thư mục Data/ (dữ liệu thử cho bản C++) từ dataset gốc.

Data/sessions/<phiên>/   pcap + conntrack + manifest của 5 phiên không dùng để train mô hình v3, v4
                         (v5 có học phiên quét cổng): SYN, ICMP, UDP, quét cổng, bình thường

Chạy:  python scripts/make_test_data.py
"""
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
ROOT = next(p for p in [HERE, *HERE.parents] if (p / "Data/Raw/Data_SmartHome").exists())
RAW = ROOT / "Data/Raw/Data_SmartHome"
OUT = HERE / "Data"

SESSIONS = [
    "dataset_dos/sessions/A3_dos_syn_gateway_rep1_2026-12-14",       # SYN flood
    "dataset_dos/sessions/A2_dos_icmp_gateway_rep1_2026-12-14",      # ICMP flood
    "dataset_dos/sessions/A4_ddos_udp_rep1_2026-12-07",              # UDP flood (chỉ thấy qua conntrack)
    "dataset_recon/sessions/R2_recon_syn_gateway_01_to_camera_06_top100_low_rep1_2026-12-14",  # quét cổng trong LAN
    "dataset_normal/sessions/CL6_configchange_rep2_2026-12-03",      # bình thường
]
FILES = ["capture.pcap", "conntrack_start.txt", "conntrack_end.txt", "manifest.json"]


def main():
    for s in SESSIONS:
        dst = OUT / "sessions" / Path(s).name
        dst.mkdir(parents=True, exist_ok=True)
        for f in FILES:
            shutil.copy2(RAW / s / f, dst / f)
        print(f"{dst.relative_to(HERE)}: {sum((dst / f).stat().st_size for f in FILES) / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
