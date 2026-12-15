#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <iostream>
#include <fstream>

//#include "../include/packet.h"
//#include "../include/parser.h"
#include "../include/net_packets.h"


int main(int argc, char* argv[]) {
	std::string capture_path;
	int maxPackets = -1;
	int protocol_sort = -1;
	
	std::ofstream cap_file;
	
	for (int i = 1; i < argc; i++){
		std::string arg = argv[i];
		
		if (arg[0] == '-'){
			if (arg.size() < 2) { std::cerr << "empty flag '-'" << std::endl; }
			switch(arg[1]){
				case 'o':
					if (i + 1 < argc) {
						capture_path = argv[++i];
					}
					else { 
						std::cerr << "use -o then {your_file_path}" << std::endl;
					}
					break;
				case 'n':
					if (i + 1 < argc) {
						try {
							maxPackets = std::stoi(argv[++i]);
							
							if (maxPackets <= 0) {
								std::cerr << "max packets count must be positive" << std::endl;
							}
						}
						catch (const std::invalid_argument&) {
							std::cerr << "invalid number for -n" << std::endl;
						}
					}
					else { 
						std::cerr << "use -n then {max_packets_count}" << std::endl;
					}
					break;
				case 'p':
					if (i + 1 < argc) {
						try {
							protocol_sort = std::stoi(argv[++i]);
							
							if (protocol_sort <= 0 || protocol_sort > 255) {
								std::cerr << "protocol must be in range from 1 to 255" << std::endl;
							}
						}
						catch (const std::invalid_argument&) {
							std::cerr << "invalid number for -n" << std::endl;
						}
					}
					break;
					
				default:
						std::cerr << "unknown flag -" << arg[1] << std::endl;
			}
		}
		
	}
	
	bool cap = false;
	bool limit = false;
	
	
	if (capture_path != "") {
		cap_file.open(capture_path);
		
		if (!cap_file.is_open()) {
			std::cerr << "can not open " << capture_path << std::endl;
		}
		cap = true;
	}
	
	if (maxPackets != -1) {
		limit = true;
	}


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
        
        
        if (limit) {
        	if (maxPackets > 0) {
        		if (cap) { packet.print(cap_file, protocol_sort); }
        		packet.print(std::cout, protocol_sort);
        	}
        	else {
        		return 1;
        	}
        	maxPackets--;
        }
        else {
        	if (cap) { packet.print(cap_file, protocol_sort); }
        	packet.print(std::cout, protocol_sort);
        }    
    }

    close(fd);
    cap_file.close();
};
