#include "kerlico/ip_stack/ip_stack.hpp"

#include <algorithm>
#include <cassert>

using namespace kerlico::ip_stack;

static void check_valid(const std::vector<uint8_t>& packet, size_t length,
                        const IpAddr& src, const IpAddr& dst) {
    // Seed all bytes so stale IPv6 bytes in an IPv4 address would be visible.
    IpAddr from, to;
    from.bytes.fill(0xff);
    to.bytes.fill(0xff);
    const auto original = packet;
    std::span<const uint8_t> view(packet);
    assert(trim_and_extract_ips(view, from, to));
    assert(view.data() == packet.data() && view.size() == length);
    assert(from == src && to == dst);
    assert(packet == original);

    auto owned = packet;
    from = to = {};
    assert(inspect_ip_packet(owned, from, to));
    assert(from == src && to == dst);
    assert(std::equal(owned.begin(), owned.end(), view.begin(), view.end()));
}

static void check_invalid(const std::vector<uint8_t>& packet) {
    const auto src = IpAddr::from_v4_host_u32(1);
    const auto dst = IpAddr::from_v4_host_u32(2);
    IpAddr from = src, to = dst;
    std::span<const uint8_t> view(packet);
    assert(!trim_and_extract_ips(view, from, to));
    assert(view.data() == packet.data() && view.size() == packet.size());
    assert(from == src && to == dst);
    auto owned = packet;
    assert(!trim_and_extract_ips(owned, from, to));
    assert(owned == packet && from == src && to == dst);
}

int main() {
    check_invalid({});
    check_invalid(std::vector<uint8_t>(40, 0x50));
    const auto src4 = IpAddr::parse("192.0.2.1").value();
    const auto dst4 = IpAddr::parse("198.51.100.7").value();
    // 24-byte IPv4 header with options, three payload bytes and two padding bytes.
    std::vector<uint8_t> v4{0x46, 0, 0, 27, 0, 0, 0, 0, 64, 17, 0, 0,
                            192, 0, 2, 1, 198, 51, 100, 7, 1, 1, 0, 0,
                            0x12, 0x34, 0x56, 0, 0xab};
    check_valid(v4, 27, src4, dst4);
    v4[3] = 30;
    check_invalid(v4);  // Total length exceeds the available bytes.
    v4[3] = 23;
    check_invalid(v4);  // Total length is shorter than the options header.
    v4[0] = 0x44;
    check_invalid(v4);  // IHL is shorter than the minimum header.
    v4[0] = 0x45;
    v4[3] = 20;
    v4.resize(20);
    check_valid(v4, 20, src4, dst4);
    v4.pop_back();
    check_invalid(v4);

    const auto src6 = IpAddr::parse("2001:db8::1").value();
    const auto dst6 = IpAddr::parse("2001:db8::2").value();
    std::vector<uint8_t> v6{0x60, 0, 0, 0, 0, 3, 17, 64};
    v6.insert(v6.end(), src6.bytes.begin(), src6.bytes.end());
    v6.insert(v6.end(), dst6.bytes.begin(), dst6.bytes.end());
    v6.insert(v6.end(), {0x12, 0x34, 0x56, 0, 0xab});
    check_valid(v6, 43, src6, dst6);
    v6[4] = 1;
    check_invalid(v6);  // The high byte of the payload length matters.
    v6[4] = v6[5] = 0;
    check_valid(v6, 40, src6, dst6);
    v6.resize(39);
    check_invalid(v6);
}
