"""Đường dẫn, hằng số và danh mục thiết bị. Mọi ngưỡng của pipeline nằm ở đây."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "Data").is_dir())
SERVER = (ROOT / "Data/After_Process").is_dir()   # server để dữ liệu gốc ở Data/Raw, kết quả ở Data/After_Process
RAW = ROOT / ("Data/Raw/after_process" if SERVER else "Data/after_process")          # dữ liệu gốc, CHỈ ĐỌC
OUT = ROOT / ("Data/After_Process/smarthome_v4" if SERVER else "Data/smarthome_v4")  # kết quả
CACHE = OUT / "_cache"
FEAT = OUT / "features"

# ------ Mạng ------------------------------------------------------------------------------------------------
def ip(s):
    a, b, c, d = map(int, s.split("."))
    return a << 24 | b << 16 | c << 8 | d

def mac(s):
    return int(s.replace(":", ""), 16)

def mac_str(m):
    return ":".join(f"{m:012x}"[k:k + 2] for k in range(0, 12, 2))

LAN_NET, LAN_MASK = ip("192.168.1.0"), 0xFFFFFF00
ROUTER_IP, VICTIM_IP = ip("192.168.1.1"), ip("10.20.0.2")
ROUTER_MAC = mac("a4:f4:c2:0b:93:05")
RPI_MAC = mac("dc:a6:32:c8:be:fe")             # Raspberry Pi điều khiển
VICTIM_HOST_MAC = mac("50:bb:b5:e9:ae:30")     # laptop_02, mang IP nạn nhân trong phiên DoS
COLLECTOR_MAC = mac("50:e0:85:bf:b9:4a")       # laptop_03, máy thu dữ liệu
GATEWAY_14_MAC = mac("a4:f4:c2:0b:7e:9f")      # gateway thật trong mọi phiên tấn công; manifest hay ghi nhầm sang máy .44
COLLECTOR_SSH_PKTS = 1000                      # máy nào có từng này gói SSH với router thì là máy thu

# ------ Giống chương trình C++ trên router (Deploy/) ----------------------------------------------------------
FLOW_TIMEOUT = 30      # giây im lặng để một luồng được tính là mới (nhánh pcap)
MEMORY = 60            # giây nhớ của các bộ đếm LAN
WINDOW = 10            # số bản chụp để xét luồng một chiều
MAX_REPLY_INV = 10     # một chiều: gói vào < 1/10 gói ra
KEEP_MISSING = 60      # số bản chụp vẫn nhớ một luồng không thấy

# ------ Ngoại lệ conntrack ----------------------------------------------------------------------------------
BASELINE = 3           # bản chụp đầu sót tới 32% số luồng: 3 bản đầu chỉ lấy mốc
MAX_SNAP_GAP = 2.0     # hai bản chụp cách nhau quá mức này: các giây ở giữa là THIẾU số liệu

# ------ Giả lập offload cho phiên thu lúc tắt offload ----------------------------------------------------------
OFFLOAD_OFF_SHARE = 0.2   # tỷ lệ gói UDP dồn dập từ gói thứ 11 của luồng: bật offload dưới 0,07, tắt offload từ 0,45
SEE_UDP, SEE_TCP = 3, 4   # số gói đầu mỗi luồng còn thấy trên br-lan (TCP: không tính SYN, FIN, RST)
SEE_AGAIN = 60         # luồng im lâu hơn mức này thì hiện lại từ đầu
SYNC_PERIOD = 1.04     # giây; offload dồn bộ đếm vào conntrack theo nhịp này

# ------ Vắng mặt --------------------------------------------------------------------------------------------
ABSENT_AFTER = {"camera": 16, "gateway": 25}   # camera ping mỗi 5 giây, gateway có gói mỗi 10 giây
ABSENT_OTHER, ABSENT_ARP = 20, 3               # máy khác: im quá 20 giây VÀ (vào lại Wi-Fi/DHCP hoặc router hỏi ARP 3 lần không ai đáp)
REJOIN_AFTER = 5                               # im từ chừng này giây rồi có gói vào lại Wi-Fi: chắc chắn đã rời mạng
PCAP_DEAD = 10                                 # cả mạng không có gói nào lâu hơn mức này: pcap mất dữ liệu

# ------ Nhãn ------------------------------------------------------------------------------------------------
CLASSES = ["normal", "syn", "icmp", "udp", "scan"]
MARGIN = 5             # giây ignore quanh mép tấn công
MIN_PPS = 10           # giây có từ chừng này gói tới nạn nhân mới được xét là flood
MIN_FLOOD_S = 10       # đợt ngắn hơn thì bỏ (ignore)
SCAN_TURN_GAP = 120    # các gói dò cách nhau dưới mức này thuộc cùng một lượt quét
SCAN_MIN_TARGETS = {"R1": 10}          # số đích khác nhau trong 60 giây để một giây là scan (R1: IP bị hỏi ARP, máy thường tới 7)
SCAN_MIN_TARGETS_DEFAULT = 5

# ------ Cửa sổ và chia tập ------------------------------------------------------------------------------------
T, T_CT = 10, 30
IDLE_KEEP = 0.1        # giữ 10% cửa sổ normal toàn số 0
MAX_WINDOWS = 3600     # tối đa mỗi (phiên, thiết bị, nhãn): phiên quét 9 giờ không lấn át phiên khác
MAX_WINDOWS_OLD = 600  # như trên, cho phiên không có conntrack từng giây (chỉ để kiểm tra)
N_FOLDS = 4
SEED = 42

# ------ Thiết bị ----------------------------------------------------------------------------------------------
def load_devices():
    """{mac: (device_id, type)} từ device_map.json của các tập, thêm máy hạ tầng."""
    dev = {}
    for f in sorted(RAW.glob("*/*/device_map.json")):
        for name, v in json.loads(f.read_text()).items():
            if v["type"] != "victim_server":
                dev[mac(v["mac"].lower())] = ("gateway_44" if name == "gateway_01" else name, v["type"])
    dev[GATEWAY_14_MAC] = ("gateway_14", "gateway")
    dev[ROUTER_MAC] = ("router", "infra")
    dev[RPI_MAC] = ("rpi_controller", "infra")
    return dev

def load_exceptions():
    """Ngoại lệ không quy tắc nào tự nhận ra được, ghi tay trong ngoai_le.json."""
    return json.loads((HERE / "ngoai_le.json").read_text())
