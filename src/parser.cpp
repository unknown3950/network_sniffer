#include "../include/parser.h"
#include <arpa/inet.h>
#include <cstring>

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
		////////////////////////////////
		//std::memcpy(&raw_src_port, data + 54, 2);
		//std::memcpy(&raw_dst_port, data + 56, 2);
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
