#include "icmp.hpp"

#include <cstring>
#include <arpa/inet.h>
#include <netinet/in.h>

// ---------------------------------------------------------------
// Packet layout constants
// ---------------------------------------------------------------
static constexpr uint8_t PROTO_ICMP     = 1;
static constexpr uint8_t ICMP_ECHO_REQ  = 8;   // ping request
static constexpr uint8_t ICMP_ECHO_REP  = 0;   // ping reply

// ---------------------------------------------------------------
// Internet checksum (RFC 1071)
// Used for both IP header and ICMP checksums.
// ---------------------------------------------------------------
static uint16_t checksum(const void* data, size_t len)
{
    const uint16_t* ptr = reinterpret_cast<const uint16_t*>(data);
    uint32_t sum = 0;

    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len == 1)
        sum += *reinterpret_cast<const uint8_t*>(ptr);

    // Fold 32-bit sum into 16 bits
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);

    return static_cast<uint16_t>(~sum);
}

// ---------------------------------------------------------------
// IP header (no options, 20 bytes)
// ---------------------------------------------------------------
#pragma pack(push, 1)
struct IPHeader {
    uint8_t  version_ihl  = 0x45;   // IPv4, IHL=5 (20 bytes)
    uint8_t  dscp_ecn     = 0;
    uint16_t total_length = 0;
    uint16_t id           = 0;
    uint16_t flags_frag   = 0;
    uint8_t  ttl          = 64;
    uint8_t  protocol     = 0;
    uint16_t checksum     = 0;
    uint32_t src_ip       = 0;
    uint32_t dst_ip       = 0;

    uint8_t ihl_bytes() const { return (version_ihl & 0xF) * 4; }
};

struct ICMPHeader {
    uint8_t  type     = 0;
    uint8_t  code     = 0;
    uint16_t checksum = 0;
    uint16_t id       = 0;
    uint16_t seq      = 0;
};
#pragma pack(pop)

// ---------------------------------------------------------------
// handle_icmp
// pkt     : raw IP packet (in/out — modified in place to become the reply)
// len     : length of incoming packet
// reply_len : set to reply packet length on return true
// ---------------------------------------------------------------
bool handle_icmp(uint8_t* pkt, size_t len, size_t& reply_len)
{
    // Need at least IP + ICMP headers
    if (len < sizeof(IPHeader) + sizeof(ICMPHeader))
        return false;

    auto* ip = reinterpret_cast<IPHeader*>(pkt);

    // Only handle ICMP
    if (ip->protocol != PROTO_ICMP)
        return false;

    uint8_t ip_hlen = ip->ihl_bytes();
    if (len < ip_hlen + sizeof(ICMPHeader))
        return false;

    auto* icmp = reinterpret_cast<ICMPHeader*>(pkt + ip_hlen);

    // Only handle echo requests
    if (icmp->type != ICMP_ECHO_REQ || icmp->code != 0)
        return false;

    // ---- Build the reply in place ----

    // 1. Swap src/dst IP
    uint32_t tmp = ip->src_ip;
    ip->src_ip   = ip->dst_ip;
    ip->dst_ip   = tmp;

    // 2. Reset IP checksum
    ip->checksum = 0;
    ip->checksum = checksum(ip, ip_hlen);

    // 3. Change ICMP type to echo reply
    icmp->type     = ICMP_ECHO_REP;
    icmp->checksum = 0;

    // 4. Recompute ICMP checksum over ICMP header + data
    size_t icmp_len = len - ip_hlen;
    icmp->checksum  = checksum(icmp, icmp_len);

    reply_len = len;
    return true;
}