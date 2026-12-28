"""Đọc capture.pcap bằng numpy (không cần tshark)."""
import struct

import numpy as np
import pandas as pd

_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
          b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
_K = 128          # số byte đầu mỗi gói được đọc; đủ tới cổng của gói gốc nằm trong ICMP unreachable


def _packet_index(path):
    """Vị trí, thời điểm, độ dài của từng gói. Đuôi file bị cắt dở thì bỏ gói cuối."""
    a = np.memmap(path, dtype="u1", mode="r")
    if len(a) < 24:
        return a, *(np.zeros(0) for _ in range(4))
    order, scale = _MAGIC[bytes(a[:4])]
    head, buf, size = struct.Struct(order + "IIII").unpack_from, memoryview(a), len(a)
    off, ts, cap, length, p = [], [], [], [], 24
    while p + 16 <= size:
        s, u, c, n = head(buf, p)
        if c > 262144 or p + 16 + c > size:
            break
        off.append(p + 16); ts.append(s + u * scale); cap.append(c); length.append(n)
        p += 16 + c
    return a, np.array(off, "i8"), np.array(ts, "f8"), np.array(cap, "i8"), np.array(length, "i8")


def read_pcap(path):
    """Mỗi gói một dòng, xếp theo thời gian. IP và MAC là số nguyên.

    kind: 4 = IPv4, 1 = hỏi ARP, 2 = trả lời ARP, 0 = loại khác (IPv6, khung XID...), chỉ dùng để biết thiết bị có mặt.
    Gói ICMP unreachable: sport, dport là cổng của gói gốc nằm bên trong, giống tshark và C++.
    """
    a, off, ts, cap, length = _packet_index(path)
    parts = []
    for b in range(0, len(off), 400_000):
        o, c = off[b:b + 400_000], cap[b:b + 400_000]
        n = len(o)
        d = a[np.minimum(o[:, None] + np.arange(_K), len(a) - 1)]
        d[np.arange(_K)[None, :] >= c[:, None]] = 0
        r = np.arange(n)
        u8 = lambda q: d[r, q].astype("i8")
        u16 = lambda q: u8(q) << 8 | u8(q + 1)
        u32 = lambda q: u16(q) << 16 | u16(q + 2)
        z = np.zeros(n, "i8")

        ether = u16(z + 12)
        vlan = ether == 0x8100
        ether, h = np.where(vlan, u16(z + 16), ether), z + 14 + 4 * vlan
        v4 = (ether == 0x0800) & (u8(h) >> 4 == 4)
        arp = ether == 0x0806
        proto = np.where(v4, u8(h + 9), -1)
        l4 = np.minimum(h + (u8(h) & 15) * 4, _K - 30)
        first = u16(h + 6) & 0x1FFF == 0
        tcp, udp, icmp = v4 & first & (proto == 6), v4 & first & (proto == 17), v4 & first & (proto == 1)
        itype = np.where(icmp, u8(l4), -1)
        inner = np.minimum(l4 + 8 + (u8(np.minimum(l4 + 8, _K - 26)) & 15) * 4, _K - 4)
        has_port, bad = tcp | udp, icmp & (itype == 3)
        port = lambda k: np.where(has_port, u16(l4 + k), np.where(bad, u16(inner + k), -1))
        parts.append(pd.DataFrame({
            "t": ts[b:b + 400_000],
            "eth_src": u16(z + 6) << 32 | u32(z + 8), "eth_dst": u16(z) << 32 | u32(z + 2),
            "kind": np.select([v4, arp], [4, u16(h + 6)], 0).astype("i1"),
            "xid": (ether < 0x600),
            "ip_src": np.select([v4, arp], [u32(h + 12), u32(h + 14)], -1), "ip_dst": np.select([v4, arp], [u32(h + 16), u32(h + 24)], -1),
            "proto": proto.astype("i2"), "sport": port(0).astype("i4"), "dport": port(2).astype("i4"),
            "tcp_flags": np.where(tcp, u8(l4 + 13), 0).astype("i2"), "icmp_type": itype.astype("i2"),
            "length": length[b:b + 400_000].astype("i4")}))
    pk = pd.concat(parts, ignore_index=True)
    return pk.sort_values("t", kind="stable", ignore_index=True)      # gói từ nhiều nhân CPU ghi lệch nhau vài mili giây
