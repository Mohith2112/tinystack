#pragma once
#include <cstdint>
#include <cstddef>
#include <map>
#include <vector>
#include <functional>

enum class TcpState { CLOSED, LISTEN, SYN_RECEIVED, ESTABLISHED, FIN_WAIT_1, FIN_WAIT_2, TIME_WAIT, CLOSE_WAIT, LAST_ACK };
const char* tcp_state_str(TcpState s);

struct TcpConn {
    uint32_t local_ip=0,remote_ip=0;
    uint16_t local_port=0,remote_port=0;
    TcpState state=TcpState::LISTEN;
    uint32_t snd_una=0,snd_nxt=0,snd_wnd=0,iss=0;
    uint32_t rcv_nxt=0,rcv_wnd=65535,irs=0;
    std::vector<uint8_t> recv_buf,send_buf;
};

struct TcpKey {
    uint32_t remote_ip;
    uint16_t remote_port,local_port;
    bool operator<(const TcpKey&o)const{
        if(remote_ip!=o.remote_ip)return remote_ip<o.remote_ip;
        if(remote_port!=o.remote_port)return remote_port<o.remote_port;
        return local_port<o.local_port;
    }
};

class TcpStack;
using SendFn=std::function<void(const uint8_t*,size_t)>;
using DataFn=std::function<void(TcpConn&,const uint8_t*,size_t,TcpStack&)>;

class TcpStack {
public:
    TcpStack(uint32_t local_ip,uint16_t listen_port,SendFn send,DataFn on_data);
    bool handle_packet(uint8_t* pkt,size_t len);
    void send_data(TcpConn& conn,const uint8_t* data,size_t len);
    void send_fin_ack(TcpConn& conn);
private:
    uint32_t local_ip_;
    uint16_t listen_port_;
    SendFn send_;
    DataFn on_data_;
    std::map<TcpKey,TcpConn> conns_;
    void handle_segment(TcpConn&,uint8_t*,size_t,uint8_t*,size_t);
    void send_syn_ack(TcpConn&);
    void send_ack(TcpConn&);
    void build_and_send(TcpConn&,uint8_t,const uint8_t*,size_t);
};
