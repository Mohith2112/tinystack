#pragma once

#include <string>
#include <stdexcept>
#include <cstdint>

// TUN device wrapper for macOS (utun)
// Opens /dev/utunX, configures IP, and exposes read/write on raw IP packets.

class TunDevice {
public:
    // Opens the next available utun device and assigns it the given IP/netmask.
    // e.g. TunDevice tun("10.0.0.1", "255.255.255.0");
    TunDevice(const std::string& ip, const std::string& netmask);
    ~TunDevice();

    // No copy — owns the fd
    TunDevice(const TunDevice&) = delete;
    TunDevice& operator=(const TunDevice&) = delete;

    // Read one raw IP packet (blocks until available).
    // Returns number of bytes read, or -1 on error.
    // buf must be at least MTU (1500) bytes.
    ssize_t read_packet(uint8_t* buf, size_t len);

    // Write one raw IP packet back into the TUN device.
    ssize_t write_packet(const uint8_t* buf, size_t len);

    const std::string& name() const { return name_; }
    const std::string& ip()   const { return ip_;   }
    int fd() const { return fd_; }

private:
    int         fd_   = -1;
    std::string name_;
    std::string ip_;

    void configure(const std::string& netmask);
};