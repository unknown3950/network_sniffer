#include "../include/net_packets.h"
#include <arpa/inet.h>
#include <cstring>
#include <format>
#include <iostream>




void _packet::print(std::ostream &out, const int &protocol_sort, int *n){
	if (protocol_sort != -1) {
		if (protocol != static_cast<uint8_t>(protocol_sort)) {
			return;
		}
	}

	out << '\n';
	
	out << "=================================================" << '\n';	
	out << std::format("MAC: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}"
	" -> {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n", 
	src_mac[0], src_mac[1], src_mac[2], src_mac[3], src_mac[4], src_mac[5], dst_mac[0],
	dst_mac[1], dst_mac[2], dst_mac[3], dst_mac[4], dst_mac[5]);

	if (ether_type == 0x0800)
	{
		out << std::format("IPv4: {}.{}.{}.{} -> {}.{}.{}.{}\n",
        src_ipv4[0], src_ipv4[1], src_ipv4[2], src_ipv4[3],
        dst_ipv4[0], dst_ipv4[1], dst_ipv4[2], dst_ipv4[3]);
	}
	else if (ether_type == 0x86DD)
	{
		char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
		
        inet_ntop(AF_INET6, src_ipv6.data(), src, sizeof(src));
        inet_ntop(AF_INET6, dst_ipv6.data(), dst, sizeof(dst));
        
        out << std::format("IPv6: {} -> {}\n", src, dst);
	}
		
	if (protocol == 6)
	{
		out << std::format("TCP: {} -> {}", src_port, dst_port);
	}
	else if (protocol == 17)
	{
		out << std::format("UDP: {} -> {}", src_port, dst_port);
	}
	else if (protocol != 0)
	{
		out << std::format("Protocol {}: {} -> {}", protocol, src_port, dst_port);
	}
		
	if (!payload.empty())
	{
		out << '\n';
		out << std::format("Data ({} bytes):\n", payload.size());
			
		for (uint8_t b : payload)
		{
			out << std::format("{}", (b >= 32 && b <= 126) ? static_cast<char>(b) : '.');
		}
	}
	
	if (n) {
		(*n)--;
	}
	
}


_packet parse(const uint8_t *data, const size_t &n, const uint8_t &ssl_pkt)
{
	_packet output;
	
	if (n < 14) {
        return output;
    }
	
	
	std::memcpy(output.dst_mac.data(), data, 6);
	std::memcpy(output.src_mac.data(), data + 6, 6);
	
	uint16_t raw_type = 0;
	std::memcpy(&raw_type, data + 12, 2);
	output.ether_type = ntohs(raw_type);
	
	size_t l4_offset = 0;
	
	uint16_t raw_src_port = 0;
	uint16_t raw_dst_port = 0;
	
	if (output.ether_type == 0x0800 && n >= 34)
	{
		std::memcpy(output.src_ipv4.data(), data + 26, 4);
		std::memcpy(output.dst_ipv4.data(), data + 30, 4);
		
		output.protocol = data[23];
		
		size_t ip_header_len = (data[14] & 0x0F) * 4;
		
		if (ip_header_len >= 20)
		{
			l4_offset = 14 + ip_header_len;
		}
		
	}
	
	else if (output.ether_type == 0x86DD && n >= 54)
	{
		std::memcpy(output.src_ipv6.data(), data + 22, 16);
		std::memcpy(output.dst_ipv6.data(), data + 38, 16);
		
		output.protocol = data[20];
		l4_offset = 54;
	}
	
	if (l4_offset > 0)
	{
		if (n >= l4_offset + 4)
		{
			std::memcpy(&raw_src_port, data + l4_offset, 2);
			std::memcpy(&raw_dst_port, data + l4_offset + 2, 2);
			
			output.src_port = ntohs(raw_src_port);
			output.dst_port = ntohs(raw_dst_port);
		}
		
		size_t payload_offset = 0;
		
		if (output.protocol == 17)
		{
			payload_offset = l4_offset + 8;
		}
		else if (output.protocol == 6 && n >= l4_offset + 20)
		{
			size_t tcp_header_len = (data[l4_offset + 12] >> 4) * 4;
			if (tcp_header_len >= 20)
			{
				payload_offset = l4_offset + tcp_header_len;
			}
		}
		
		if (payload_offset > 0 && n > payload_offset)
		{
			output.payload.assign(data + payload_offset, data + n);
		}
	}
	
	
	return output;
}


