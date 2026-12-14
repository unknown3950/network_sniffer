#pragma once

#include <array>
#include <cstdint>
#include <vector>

struct _packet {
    uint16_t ether_type = 0;

    std::array<uint8_t, 6> dst_mac{};
    std::array<uint8_t, 6> src_mac{};
    
    std::array<uint8_t, 4> src_ipv4{};
    std::array<uint8_t, 4> dst_ipv4{};

    std::array<uint8_t, 16> src_ipv6{};
    std::array<uint8_t, 16> dst_ipv6{};
    
    uint8_t protocol = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    
    std::vector<uint8_t> payload;
    
    void print();
};
