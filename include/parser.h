#pragma once

#include "packet.h"
#include <cstddef>
#include <cstdint>


_packet parse(const uint8_t *data, const size_t &n, const uint8_t &ssl_pkt);


