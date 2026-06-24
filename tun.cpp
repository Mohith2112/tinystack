#include "tun.hpp"

#include <iostream>
#include <sstream>
#include <cstring>
#include <cerrno>
#include <stdexcept>

#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

// macOS utun is accessed via a PF_SYSTEM socket, not a /dev file.
// The kernel control name is "com.apple.net.utun_control".
// After connecting, the OS assigns a utunX interface name.

static constexpr char UTUN_CONTROL_NAME[] = "com.apple.net.utun_control";
static constexpr int  UTUN_OPT_IFNAME     = 2;   // getsockopt to retrieve interface name
static constexpr int  MTU                 = 1500;

// ------------------------------------------------------------------
// Open the utun device
// ------------------------------------------------------------------
TunDevice::TunDevice(const std::string& ip, const std::string& netmask)
    : ip_(ip)
{
    // 1. Create a PF_SYSTEM socket
    fd_ = ::socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd_ < 0)
        throw std::runtime_error(std::string("socket(PF_SYSTEM): ") + strerror(errno));

    // 2. Look up the control ID for the utun kernel extension
    ctl_info ci{};
    ::strlcpy(ci.ctl_name, UTUN_CONTROL_NAME, sizeof(ci.ctl_name));
    if (::ioctl(fd_, CTLIOCGINFO, &ci) < 0) {
        ::close(fd_);
        throw std::runtime_error(std::string("ioctl(CTLIOCGINFO): ") + strerror(errno));
    }

    // 3. Connect — unit=0 means "give me the next free utunX"
    sockaddr_ctl sc{};
    sc.sc_len     = sizeof(sc);
    sc.sc_family  = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_id      = ci.ctl_id;
    sc.sc_unit    = 0;   // 0 = auto-assign

    if (::connect(fd_, reinterpret_cast<sockaddr*>(&sc), sizeof(sc)) < 0) {
        ::close(fd_);
        throw std::runtime_error(std::string("connect(utun): ") + strerror(errno));
    }

    // 4. Retrieve the assigned interface name (e.g. "utun3")
    char ifname[IFNAMSIZ]{};
    socklen_t ifname_len = sizeof(ifname);
    if (::getsockopt(fd_, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname, &ifname_len) < 0) {
        ::close(fd_);
        throw std::runtime_error(std::string("getsockopt(UTUN_OPT_IFNAME): ") + strerror(errno));
    }
    name_ = ifname;

    std::cout << "[tun] opened " << name_ << " (fd=" << fd_ << ")\n";

    // 5. Assign IP address and bring the interface up
    configure(netmask);
}

// ------------------------------------------------------------------
// Configure IP via ifconfig (simplest portable approach on macOS)
// ------------------------------------------------------------------
void TunDevice::configure(const std::string& netmask)
{
    // ifconfig utunX inet <ip> <ip> netmask <mask>
    // On macOS point-to-point TUN: src and dst are the same IP.
    std::ostringstream cmd;
    cmd << "ifconfig " << name_
        << " inet " << ip_ << " " << ip_
        << " netmask " << netmask
        << " up";

    std::cout << "[tun] " << cmd.str() << "\n";

    int ret = ::system(cmd.str().c_str());
    if (ret != 0)
        throw std::runtime_error("ifconfig failed — try running as root (sudo)");

    std::cout << "[tun] interface " << name_ << " is up at " << ip_ << "\n";
}

// ------------------------------------------------------------------
// Destructor
// ------------------------------------------------------------------
TunDevice::~TunDevice()
{
    if (fd_ >= 0) {
        ::close(fd_);
        std::cout << "[tun] closed " << name_ << "\n";
    }
}

// ------------------------------------------------------------------
// Read one IP packet
// ------------------------------------------------------------------
// macOS utun prepends a 4-byte "address family" header (AF_INET = 0x00000002
// in network byte order) before each packet. We strip it on read and add it
// on write so callers always deal with raw IP packets.
// ------------------------------------------------------------------

static constexpr int AF_HEADER_LEN = 4;

ssize_t TunDevice::read_packet(uint8_t* buf, size_t len)
{
    // Temporary buffer with room for the 4-byte AF header
    uint8_t tmp[MTU + AF_HEADER_LEN];

    ssize_t n = ::read(fd_, tmp, sizeof(tmp));
    if (n < 0) return -1;
    if (n <= AF_HEADER_LEN) return 0;   // empty / header-only frame

    // Strip the 4-byte AF header
    n -= AF_HEADER_LEN;
    size_t copy_len = static_cast<size_t>(n) < len ? static_cast<size_t>(n) : len;
    ::memcpy(buf, tmp + AF_HEADER_LEN, copy_len);
    return static_cast<ssize_t>(copy_len);
}

// ------------------------------------------------------------------
// Write one IP packet
// ------------------------------------------------------------------
ssize_t TunDevice::write_packet(const uint8_t* buf, size_t len)
{
    // Prepend 4-byte AF_INET header
    uint8_t tmp[MTU + AF_HEADER_LEN];
    uint32_t af = htonl(AF_INET);
    ::memcpy(tmp, &af, AF_HEADER_LEN);
    ::memcpy(tmp + AF_HEADER_LEN, buf, len);

    ssize_t n = ::write(fd_, tmp, len + AF_HEADER_LEN);
    if (n < 0) return -1;
    return n - AF_HEADER_LEN;
}