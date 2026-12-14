#include "../include/packet.h"
#include <arpa/inet.h>
#include <cstdio>
#include <iostream>


void _packet::print(){
	std::cout << std::endl;
		
		std::cout << "======================================" << std::endl;	
		std::printf("MAC: %02x:%02x:%02x:%02x:%02x:%02x -> %02x:%02x:%02x:%02x:%02x:%02x\n", 
		src_mac[0], src_mac[1], src_mac[2], src_mac[3], src_mac[4], src_mac[5], dst_mac[0],
		 dst_mac[1], dst_mac[2], dst_mac[3], dst_mac[4], dst_mac[5]);
		
		if (ether_type == 0x0800)
		{
			std::printf("IPv4: %u.%u.%u.%u -> %u.%u.%u.%u\n",
            src_ipv4[0], src_ipv4[1], src_ipv4[2], src_ipv4[3],
            dst_ipv4[0], dst_ipv4[1], dst_ipv4[2], dst_ipv4[3]);
		}
		else if (ether_type == 0x86DD)
		{
			char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
			std::printf("IPv6: %s -> %s\n",
            inet_ntop(AF_INET6, src_ipv6.data(), src, sizeof(src)),
            inet_ntop(AF_INET6, dst_ipv6.data(), dst, sizeof(dst)));
		}
		
		if (protocol == 6)
		{
			std::printf("TCP: %u -> %u", src_port, dst_port);
		}
		else if (protocol == 17)
		{
			std::printf("UDP: %u -> %u", src_port, dst_port);
		}
		else if (protocol != 0)
		{
			std::printf("Protocol %u: %u -> %u", protocol, src_port, dst_port);
		}
		
		if (!payload.empty())
		{
			std::cout << std::endl;
			std::printf("Data (%zu bytes):\n", payload.size());
			
			for (uint8_t b : payload)
			{
				std::printf("%c", (b >= 32 && b <= 126) ? b : '.');
			}
		}
}
