/**
 * @file live_input.h
 * @brief Đầu vào trực tiếp trên router: T1 bắt gói trên br-lan, T2 đọc bảng conntrack của kernel.
 */
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "conntrack.h"
#include "packet.h"
#include "pipeline_data.h"

namespace iotguard {

// ------ Dòng thời gian không bao giờ nhảy -------------------------------------------------------------------

/**
 * @brief Đồng hồ trôi đều của chương trình. Không đổi sau khi tạo, nên nhiều luồng gọi cùng lúc được.
 *
 * Router không có đồng hồ phần cứng: sau khi khởi động, giờ hệ thống có thể nhảy tới hoặc lùi nhiều ngày
 * lúc NTP đồng bộ. Nếu dùng thẳng giờ hệ thống thì nhảy tới sẽ sinh hàng nghìn giây rỗng, còn lùi thì mọi
 * gói dồn vào một giây không bao giờ đóng.
 *
 * Vì vậy mọi thời điểm bên trong chương trình là CLOCK_MONOTONIC cộng một độ lệch cố định, lấy lúc khởi động:
 * ban đầu trùng giờ hệ thống, và khi giờ hệ thống nhảy thì vẫn trôi đều. Phần đã nhảy (shift) chỉ được cộng
 * lại khi in ra, nên cảnh báo luôn mang giờ hệ thống hiện tại.
 */
class LiveClock {
public:
    /** @brief Đo độ lệch giữa giờ hệ thống và CLOCK_MONOTONIC tại lúc tạo. */
    LiveClock();
    /** @brief Thời điểm hiện tại trên dòng thời gian của chương trình. @return Giây. */
    double now() const;
    /**
     * @brief Giờ hệ thống đã nhảy bao nhiêu so với lúc khởi động.
     * @return Số giây, dương khi nhảy tới, âm khi lùi. Lệch dưới 0,1 giây coi là chưa nhảy và trả về 0.
     */
    double shift() const;

    /**
     * @brief Đổi timestamp của kernel (giờ hệ thống) sang dòng thời gian của chương trình.
     *
     * Gói được đóng dấu ngay trước khi đồng hồ nhảy sẽ lệch hẳn (quá now 0,1 giây, hoặc cũ hơn now 10 giây):
     * khi đó lấy luôn now.
     *
     * @param[in] ts Timestamp của kernel, giây.
     * @param[in] shift Giá trị vừa đọc từ shift().
     * @param[in] now Giá trị vừa đọc từ now().
     * @return Thời điểm của gói trên dòng thời gian của chương trình, giây.
     */
    static double from_system(double ts, double shift, double now);

private:
    double offset_;  ///< giờ hệ thống - CLOCK_MONOTONIC lúc khởi động
};

// ------ Bắt gói bằng AF_PACKET ------------------------------------------------------------------------------

/**
 * @brief Socket bắt gói trên một interface, đọc theo từng khối của vòng đệm (64 khối, tổng 8 MB).
 *
 * Thấy cùng những gói mà `tcpdump -i br-lan -s 256` thấy, trừ IPv6: bộ lọc trong kernel chỉ giữ IPv4, ARP và
 * frame còn nguyên thẻ VLAN, vì chương trình không dùng các gói khác.
 *   - ETH_P_ALL: thấy cả chiều vào lẫn chiều ra của interface, mỗi gói một lần. ETH_P_IP không thấy chiều ra.
 *   - promiscuous: bridge chỉ đưa lên br-lan các gói chuyển tiếp giữa hai máy trong LAN khi br-lan ở chế độ này
 *     (tcpdump lúc thu dữ liệu train cũng bật). Tự hết khi đóng socket.
 *   - Thẻ VLAN bị kernel tách khỏi frame; độ dài được cộng lại 4 byte cho giống tcpdump.
 *
 * @note Sau open(), các hàm đọc chỉ gọi từ luồng T1.
 */
class PacketSocket {
public:
    PacketSocket() = default;
    /** @brief Gỡ vòng đệm và đóng socket. */
    ~PacketSocket();
    PacketSocket(const PacketSocket&) = delete;
    PacketSocket& operator=(const PacketSocket&) = delete;

    /**
     * @brief Mở socket, gắn bộ lọc, tạo vòng đệm rồi bắt đầu nhận gói. Cần quyền root.
     * @param[in] iface Tên interface, ví dụ "br-lan".
     * @param[out] err Lý do khi thất bại; có thể là nullptr.
     * @return false nếu không có interface đó, hoặc một bước mở socket bị lỗi.
     * @note Chỉ gọi một lần cho mỗi đối tượng.
     */
    bool open(const std::string& iface, std::string* err);
    /** @brief MAC của interface, có sau khi open() thành công. @return Địa chỉ MAC. */
    const Mac& mac() const { return mac_; }

    /**
     * @brief Chờ tới khi có khối gói để đọc. Khối chưa đầy vẫn được kernel giao sau khoảng 100 ms.
     * @param[in] timeout_ms Thời gian chờ tối đa, mili giây.
     * @return true khi có khối gói để read(); false nếu hết hạn chờ, hoặc interface vừa bị tắt.
     */
    bool wait(int timeout_ms);
    /**
     * @brief Đưa mọi gói của khối đang chờ cho fn, rồi trả khối lại cho kernel.
     * @param[in] fn Hàm nhận từng gói; ts của gói là giờ hệ thống do kernel đóng dấu, tính bằng giây.
     * @warning Chỉ gọi sau khi wait() trả về true. Con trỏ PcapFrame::data chỉ hợp lệ trong lúc fn chạy.
     */
    void read(const std::function<void(const PcapFrame&)>& fn);
    /**
     * @brief Interface lúc open() có còn không.
     * @return false nếu interface đã bị xóa hoặc tạo lại: socket không nhận được gói nữa.
     */
    bool alive() const;
    /** @brief Đọc số gói kernel đã bỏ vì vòng đệm đầy. @return Tổng cộng dồn từ lúc open(). */
    uint64_t drops();

private:
    /** @brief Kernel đã giao khối kế tiếp cho chương trình chưa. @return true nếu khối đó đọc được. */
    bool ready() const;

    int fd_ = -1;
    unsigned ifindex_ = 0;
    std::string iface_;
    Mac mac_{};
    uint8_t* ring_ = nullptr;
    size_t block_ = 0;  ///< khối sẽ đọc kế tiếp
    uint64_t drops_ = 0;
};

// ------ T1: gói tin -----------------------------------------------------------------------------------------

/**
 * @brief Thân của luồng T1: đọc gói từ socket, đổi timestamp sang dòng thời gian của chương trình, đẩy theo lô.
 *
 * Chạy tới khi stop bật, interface mất (ghi lỗi vào st), hoặc không có gói nào trong cfg.idle_exit_s giây.
 * Phần tử cuối cùng đẩy vào out là kPcapEnd.
 *
 * @param[in] cfg Cấu hình; dùng batch, iface, idle_exit_s (0 = không tự dừng).
 * @param[in,out] sock Socket đã open() thành công.
 * @param[in] clock Đồng hồ của chế độ trực tiếp.
 * @param[in] stop Cờ dừng, được kiểm tra khoảng mỗi 100 ms.
 * @param[in,out] out Hàng đợi vào của aggregator.
 * @param[in,out] st Nơi ghi số gói IPv4, số gói kernel bỏ, timestamp gói mới nhất và lỗi.
 */
void run_live_packets(const PipelineConfig& cfg, PacketSocket& sock, const LiveClock& clock,
                      const std::atomic<bool>& stop, InQueue& out, PipelineStatus& st);

// ------ Đọc bảng conntrack qua netlink ----------------------------------------------------------------------

/**
 * @brief Kết nối netlink tới bảng conntrack của kernel.
 *
 * Không đọc /proc/net/nf_conntrack: file đó chậm hẳn khi bảng lớn (SYN flood 5 thiết bị: 42.933 dòng, 23,9 giây
 * một lần đọc) và có thể trả dòng trùng. Ở đây kernel lọc sẵn UDP, nên hàng chục nghìn luồng TCP của một
 * SYN flood không phải chép ra. Dùng thẳng socket netlink, không cần libnetfilter_conntrack.
 *
 * @note Sau open(), chỉ luồng T2 gọi dump().
 */
class CtNetlink {
public:
    CtNetlink() = default;
    /** @brief Đóng socket. */
    ~CtNetlink();
    CtNetlink(const CtNetlink&) = delete;
    CtNetlink& operator=(const CtNetlink&) = delete;

    /**
     * @brief Mở socket và đọc thử một lần.
     * @param[out] err Lý do khi thất bại; có thể là nullptr.
     * @return false nếu nf_conntrack_acct đang tắt (khi đó không có bộ đếm gói), không mở được socket, hoặc đọc
     *         thử bị lỗi.
     * @note Chỉ gọi một lần cho mỗi đối tượng.
     */
    bool open(std::string* err);
    /**
     * @brief Chụp bảng: mọi luồng IPv4 UDP có bộ đếm.
     *
     * Kernel không hỗ trợ lọc UDP thì tự chuyển sang lấy cả bảng rồi lọc trong chương trình.
     *
     * @param[out] out Các luồng đọc được; nội dung cũ bị xóa.
     * @return false nếu đọc lỗi giữa chừng (xem errno); khi đó out không dùng được.
     */
    bool dump(std::vector<CtEntry>& out);

private:
    /**
     * @brief Gửi yêu cầu đọc cả bảng IPv4 tới kernel.
     * @param[in] kernel_filter true: nhờ kernel chỉ trả các luồng UDP.
     * @return false nếu gửi lỗi (xem errno).
     */
    bool request(bool kernel_filter);
    /**
     * @brief Nhận toàn bộ câu trả lời của lần request() vừa gửi. Mỗi lần nhận chờ tối đa 2 giây.
     * @param[in,out] out Luồng IPv4 UDP có bộ đếm được thêm vào cuối.
     * @param[out] error Mã errno khi trả về false; giữ nguyên khi thành công.
     * @return false nếu nhận lỗi, hết hạn chờ, hoặc kernel báo lỗi.
     */
    bool receive(std::vector<CtEntry>& out, int& error);

    int fd_ = -1;
    uint32_t seq_ = 0;
    bool kernel_filter_ = true;  ///< nhờ kernel lọc UDP (từ Linux 5.8)
    std::vector<char> buf_;
};

// ------ T2: conntrack ---------------------------------------------------------------------------------------

/**
 * @brief Thân của luồng T2: chụp conntrack ngay sau khi sang giây mới, tính phần tăng, gửi cho aggregator.
 *
 * Bảng ARP (/proc/net/arp) cho biết IP nào của MAC nào, vì thiết bị bị offload hoàn toàn có thể không có gói
 * nào trên br-lan.
 * Lần đọc conntrack bị lỗi được đếm vào st.ct_failed; bản chụp thành công kế tiếp bao phủ cả khoảng đã lỡ.
 * Đọc lâu hơn 1 giây thì bỏ các nhịp đã qua.
 *
 * Chạy tới khi stop bật; phần tử cuối cùng đẩy vào out là kCtEnd.
 *
 * @param[in] cfg Cấu hình; dùng ex.lan_net, ex.lan_mask.
 * @param[in,out] nl Kết nối netlink đã open() thành công.
 * @param[in] clock Đồng hồ của chế độ trực tiếp.
 * @param[in] stop Cờ dừng, được kiểm tra ít nhất mỗi 50 ms trong lúc chờ giây mới.
 * @param[in,out] out Hàng đợi vào của aggregator.
 * @param[in,out] st Nơi đếm số lần đọc bị lỗi.
 */
void run_live_conntrack(const PipelineConfig& cfg, CtNetlink& nl, const LiveClock& clock,
                        const std::atomic<bool>& stop, InQueue& out, PipelineStatus& st);

}  // namespace iotguard
