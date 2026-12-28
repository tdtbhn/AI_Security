"""Làm sạch gói: giả lập offload, tách chiều đi/về của từng thiết bị, tìm lúc thiết bị vắng mặt."""
import numpy as np
import pandas as pd

from config import (ABSENT_AFTER, ABSENT_ARP, ABSENT_OTHER, COLLECTOR_MAC, COLLECTOR_SSH_PKTS, LAN_MASK, LAN_NET, OFFLOAD_OFF_SHARE,
                    PCAP_DEAD, REJOIN_AFTER, ROUTER_IP, ROUTER_MAC, RPI_MAC, SEE_AGAIN, SEE_TCP, SEE_UDP, VICTIM_HOST_MAC, VICTIM_IP)

in_lan = lambda x: (x & LAN_MASK) == LAN_NET
lan_host = lambda x: in_lan(x) & (x != LAN_NET | 0xFF)
top = lambda x: x // 2 ** 24                       # byte đầu của IP
is_local = lambda x: in_lan(x) | ((top(x) >= 224) & (top(x) <= 239)) | (top(x) == 255)
is_syn = lambda d: (d.proto == 6) & (d.tcp_flags & 0x12 == 0x02)

# ------ Offload ---------------------------------------------------------------------------------------------

def _flow_id(pk):
    """Số hiệu luồng, chung cho hai chiều. Bản sao do router chuyển tiếp có MAC khác nên là luồng khác."""
    a, b = pk.ip_src * 65536 + pk.sport, pk.ip_dst * 65536 + pk.dport
    router = (pk.eth_src == ROUTER_MAC) & in_lan(pk.ip_src)
    return pd.DataFrame({"lo": np.minimum(a, b), "hi": np.maximum(a, b), "p": pk.proto, "r": router}).groupby(["lo", "hi", "p", "r"], sort=False).ngroup()


def offload_was_off(pk, infra):
    """Offload bật thì sau vài gói đầu, luồng UDP biến mất khỏi pcap. Còn thấy nhiều gói dồn dập từ gói thứ 11 là offload tắt."""
    u = pk[(pk.proto == 17) & ~is_local(pk.ip_dst) & in_lan(pk.ip_src) & ~pk.eth_src.isin(infra)]
    if u.empty:
        return False
    g = u.t.groupby(_flow_id(u))
    return ((g.cumcount() >= 10) & (g.diff() < 2)).mean() > OFFLOAD_OFF_SHARE


def simulate_offload(pk):
    """Bỏ các gói mà br-lan sẽ không thấy nếu offload bật: giữ vài gói đầu mỗi luồng TCP/UDP và mọi gói SYN, FIN, RST."""
    unicast = (top(pk.ip_dst) < 224) & (pk.eth_dst // 2 ** 40 % 2 == 0)
    x = pk[pk.proto.isin([6, 17]) & (pk.sport >= 0) & (pk.tcp_flags & 0x07 == 0) & unicast & (pk.ip_src != ROUTER_IP) & (pk.ip_dst != ROUTER_IP)]
    flow = _flow_id(x)
    idle = x.t.groupby(flow).diff() > SEE_AGAIN
    nth = x.t.groupby([flow, idle.groupby(flow).cumsum()]).cumcount()
    return pk.drop(index=x.index[nth >= np.where(x.proto == 17, SEE_UDP, SEE_TCP)])

# ------ Thiết bị --------------------------------------------------------------------------------------------

def infra_macs(pk, is_dos):
    """Máy không phải thiết bị trong nhà: router, máy điều khiển, máy thu, máy chứa nạn nhân."""
    ssh = pk[(pk.proto == 6) & (((pk.dport == 22) & (pk.ip_dst == ROUTER_IP)) | ((pk.sport == 22) & (pk.ip_src == ROUTER_IP)))]
    peer = ssh.eth_src.where(ssh.eth_src != ROUTER_MAC, ssh.eth_dst).value_counts()
    return {ROUTER_MAC, RPI_MAC, COLLECTOR_MAC, *peer.index[peer >= COLLECTOR_SSH_PKTS]} | ({VICTIM_HOST_MAC} if is_dos else set())


def split_directions(pk, infra):
    """(out, inn, arp) như FeatureExtractor::on_packet. Chiều đi: MAC nguồn là thiết bị, nên bản sao mang MAC router tự bị loại."""
    pk = pk.assign(sec=np.floor(pk.t).astype("int64"))
    arp = pk[(pk.kind == 1) & ~pk.eth_src.isin(infra)].rename(columns={"eth_src": "mac"})[["mac", "sec", "ip_src", "ip_dst"]]
    v = pk[pk.kind == 4]
    ssh = (v.proto == 6) & ((v.sport == 22) | (v.dport == 22)) & ((v.ip_src == ROUTER_IP) | (v.ip_dst == ROUTER_IP))
    v = v[~ssh & (v.eth_src != RPI_MAC) & (v.eth_dst != RPI_MAC)]
    out = v[~v.eth_src.isin(infra)]
    out = out.assign(mac=out.eth_src, ext=~is_local(out.ip_dst))
    inn = v[v.eth_dst.isin(set(out.mac))]
    inn = inn.assign(mac=inn.eth_dst, ext=~is_local(inn.ip_src))
    return out, inn, arp[arp.mac.isin(set(out.mac))]


def ip_to_mac(out, arp):
    s = pd.concat([out.loc[lan_host(out.ip_src), ["ip_src", "mac"]], arp.loc[lan_host(arp.ip_src), ["ip_src", "mac"]]])
    return s.groupby("ip_src").mac.agg(lambda x: x.mode().iloc[0]).to_dict()

# ------ Vắng mặt và mất dữ liệu -------------------------------------------------------------------------------

def absences(pk, macs, ip_mac, dev_type):
    """[(mac, giây đầu, giây cuối, lý do)]: thiết bị không có trong mạng, khác với im lặng. Chỉ xét gói do chính thiết bị gửi."""
    end, found = pk.t.max(), []
    sent = pk[pk.eth_src.isin(macs)]
    ask = pk[(pk.kind == 1) & (pk.eth_src == ROUTER_MAC)]
    mac_ips = {}
    for a, m in ip_mac.items():
        mac_ips.setdefault(m, []).append(a)
    for m, g in sent.groupby("eth_src"):
        t = np.r_[g.t.values, end]
        # vào lại mạng: khung XID broadcast, hoặc xin DHCP khi chưa có IP (gateway trả lời XID cho máy khác, gia hạn DHCP thì không tính)
        join = g.t.values[((g.xid & (g.eth_dst == 0xFFFFFFFFFFFF)) | ((g.proto == 17) & (g.sport == 68) & (g.ip_src == 0))).values]
        asked = ask.t.values[ask.ip_dst.isin(mac_ips.get(m, [])).values]
        limit = ABSENT_AFTER.get(dev_type(m), ABSENT_OTHER)
        for k in np.where(np.diff(t) > min(limit, REJOIN_AFTER))[0]:
            a, b = t[k], t[k + 1]
            rejoined = b < end and np.any((join >= b - 0.01) & (join <= b + 2))
            if b - a <= limit and not rejoined:
                continue
            no_ip = m not in mac_ips
            unanswered = np.count_nonzero((asked > a + 1) & (asked < b - 1)) >= ABSENT_ARP
            if dev_type(m) in ABSENT_AFTER or rejoined or unanswered or no_ip:
                why = "vào lại Wi-Fi" if rejoined else "router hỏi ARP không ai đáp" if unanswered else "chưa từng có IP" if no_ip else f"im quá {limit} giây"
                found.append((m, int(a) + 1, int(b) - (b < end), why))
    return found


def dead_seconds(pk):
    """Các giây cả mạng không có gói nào quá lâu: pcap mất dữ liệu, không phải mạng yên."""
    t = pk.t.values
    k = np.where(np.diff(t) > PCAP_DEAD)[0]
    return [(int(t[i]) + 1, int(t[i + 1])) for i in k]
