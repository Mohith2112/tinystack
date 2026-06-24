#pragma once

#include <cstdint>
#include <cstddef>

// Returns true if this IP packet is an ICMP echo request we should reply to.
// If so, it builds the reply in-place and returns the reply length.
// Caller should write_packet() the result back into the TUN device.
bool handle_icmp(uint8_t* pkt, size_t len, size_t& reply_len);