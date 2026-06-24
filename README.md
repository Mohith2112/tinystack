# Tinystack

[![Demo](https://asciinema.org/a/AfidtQWsDJLPtf2H.svg)](https://asciinema.org/a/AfidtQWsDJLPtf2H)

A userspace TCP/IP stack written from scratch in C++, running on macOS.

No OS networking APIs. No sockets. No libraries. Just raw bytes.

```
[*] tinystack up
[*] server listening on 10.0.0.1:8080
[*] client connecting from 10.0.0.2 -> 10.0.0.1:8080

[client] sending SYN
[tcp] LISTEN  flags=S  seq=339741012  ack=0  payload=0B
[tcp] sending SYN-ACK
[client] SYN_SENT  flags=SA  seq=2015654958  payload=0B
[client] *** ESTABLISHED — sending HTTP GET ***
[tcp] *** ESTABLISHED ***
[tcp] ESTABLISHED  flags=AP  payload=58B
[tcp] sending FIN-ACK
[client] ESTABLISHED  flags=AP  payload=169B

========= HTTP RESPONSE FROM TINYSTACK =========
<html><body><h1>Hello from tinystack!</h1>
<p>TCP/IP stack written from scratch in C++.</p></body></html>
================================================
```

---

## What it implements

| Layer | Feature |
|-------|---------|
| Network | TUN virtual interface via macOS `utun` |
| IP | IPv4 parsing, header checksum |
| ICMP | Echo request/reply (responds to `ping`) |
| TCP | Full state machine: LISTEN → SYN_RECEIVED → ESTABLISHED → FIN → CLOSED |
| TCP | 3-way handshake (client + server) |
| TCP | Data transfer with ACK |
| TCP | Connection teardown (FIN/FIN-ACK) |
| HTTP | HTTP/1.0 server (serves HTML responses) |
| HTTP | HTTP/1.0 client (sends GET, receives response) |

---

## Architecture

```
┌─────────────────────────────────────┐
│              main.cpp               │
│   (event loop + internal router)    │
└────────────┬────────────────────────┘
             │
    ┌────────▼────────┐
    │   TUN Device    │  ← macOS utun (raw IP packets)
    └────────┬────────┘
             │
    ┌────────▼────────┐
    │   ICMP Handler  │  ← ping replies
    └────────┬────────┘
             │
    ┌────────▼──────────────┐
    │     TCP Stack         │  ← server (port 8080)
    │  (state machine)      │
    └────────┬──────────────┘
             │
    ┌────────▼──────────────┐
    │     TCP Client        │  ← initiates outbound connections
    └───────────────────────┘
```

Packets flow through an internal queue — the client and server communicate directly in-process without touching the OS network stack.

---

## How the TCP state machine works

```
Client                    Server
  │                          │
  │──────── SYN ────────────▶│  LISTEN → SYN_RECEIVED
  │◀─────── SYN-ACK ─────────│  sends SYN-ACK
  │──────── ACK ────────────▶│  SYN_RECEIVED → ESTABLISHED
  │                          │
  │──── HTTP GET (PSH) ─────▶│  receives data, calls on_data()
  │◀─── HTTP 200 + FIN ──────│  sends response + FIN-ACK
  │──────── ACK+FIN ────────▶│  client acknowledges
  │◀─────── ACK ─────────────│  CLOSED
```

---

## Build

**Requirements:** macOS, cmake, clang (Xcode command line tools)

```bash
git clone https://github.com/yourusername/tinystack
cd tinystack
mkdir build && cd build
cmake ..
make
sudo ./tinystack   # needs root to open TUN device
```

In a second terminal, test ping:
```bash
ping 10.0.0.1
```

Or hit the HTTP server:
```bash
curl http://10.0.0.1:8080/
```

---

## File structure

```
tinystack/
├── tun.hpp / tun.cpp        # macOS utun device (raw IP I/O)
├── icmp.hpp / icmp.cpp      # ICMP echo request/reply
├── tcp.hpp / tcp.cpp        # TCP server state machine
├── tcp_client.hpp / .cpp    # TCP client (outbound connections)
├── main.cpp                 # Event loop + HTTP handlers
└── CMakeLists.txt
```

---

## Key concepts demonstrated

- **TUN device internals** — opening `utun` via `PF_SYSTEM` socket on macOS, stripping the 4-byte AF header
- **Internet checksum** (RFC 1071) — implemented for both IP and TCP headers
- **TCP pseudo-header** — used for TCP checksum calculation
- **TCP state machine** (RFC 793) — full implementation from LISTEN to CLOSED
- **In-process packet routing** — client and server exchange packets via an internal queue without OS involvement
- **Non-blocking I/O** — TUN fd set to `O_NONBLOCK` so the event loop can drain internal packets without blocking

---

## What's next

- [ ] Retransmission timer (RFC 793 §3.7)
- [ ] Sliding window flow control
- [ ] Out-of-order segment buffering
- [ ] TCP options (MSS, window scaling)
- [ ] UDP support
- [ ] ARP for multi-host routing

---

## License

MIT
