#pragma once
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <functional>

enum class ClientState { IDLE, SYN_SENT, ESTABLISHED, FIN_WAIT_1, FIN_WAIT_2, TIME_WAIT, CLOSED };
const char* client_state_str(ClientState s);
using SendFn2    = std::function<void(const uint8_t*, size_t)>;
using ResponseFn = std::function<void(const std::string&)>;

class TcpClient {
public:
    TcpClient(uint32_t local_ip, uint32_t remote_ip,
              uint16_t local_port, uint16_t remote_port,
              SendFn2 send, ResponseFn on_response);
    bool handle_packet(uint8_t* pkt, size_t len);
    void connect();
    bool is_done() const { return state_ == ClientState::CLOSED || state_ == ClientState::TIME_WAIT; }
private:
    uint32_t local_ip_, remote_ip_;
    uint16_t local_port_, remote_port_;
    SendFn2 send_; ResponseFn on_response_;
    ClientState state_ = ClientState::IDLE;
    uint32_t snd_nxt_=0, snd_una_=0, iss_=0, rcv_nxt_=0;
    uint16_t snd_wnd_=65535;
    std::string response_buf_;
    void build_and_send(uint8_t flags, const uint8_t* data=nullptr, size_t dlen=0);
    void send_ack(); void send_fin();
};
