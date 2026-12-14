#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <iostream>

#include "../include/packet.h"
#include "../include/parser.h"



int main() {
    const int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));

    if (fd < 0) {
        std::cerr << "SOCKET ERROR\n";
        return 1;
    }

    std::array<uint8_t, 65536> buffer = {};

    while (true) {
        sockaddr_ll address = {};
        socklen_t addr_l = sizeof(address);

        const ssize_t n = recvfrom(
            fd,
            buffer.data(),
            buffer.size(),
            0,
            (sockaddr*)&address,
            &addr_l
        );

        if (n == 0) {
            continue;
        }
        if (n == -1) {
            std::cerr << "n = -1";
            break;
        }

        _packet packet = parse(buffer.data(), (size_t)n, address.sll_pkttype);
        packet.print();
    }

    close(fd);
};
