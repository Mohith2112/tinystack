#include "tcp_client.hpp"
#include <iostream>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <vector>
#include <arpa/inet.h>
#include <netinet/in.h>

static constexpr uint8_t TF_FIN=0x01,TF_SYN=0x02,TF_RST=0x04,TF_PSH=0x08,TF_ACK=0x10;

#pragma pack(push,1)
struct CIPHdr{uint8_t version_ihl=0x45,dscp=0;uint16_t total_len=0,id=0,flags_frag=0;uint8_t ttl=64,protocol=6;uint16_t checksum=0;uint32_t src_ip=0,dst_ip=0;uint8_t ihl_bytes()const{return(version_ihl&0xF)*4;}};
struct CTCPHdr{uint16_t src_port=0,dst_port=0;uint32_t seq=0,ack_num=0;uint8_t data_off=0x50,flags=0;uint16_t window=0,checksum=0,urgent=0;uint8_t header_len()const{return(data_off>>4)*4;}};
#pragma pack(pop)

static uint16_t c_inet_cksum(const void*data,size_t len){const uint16_t*p=(const uint16_t*)data;uint32_t s=0;while(len>1){s+=*p++;len-=2;}if(len)s+=*(const uint8_t*)p;while(s>>16)s=(s&0xFFFF)+(s>>16);return(uint16_t)~s;}
static uint16_t c_tcp_cksum(uint32_t src,uint32_t dst,const uint8_t*seg,size_t sl){struct{uint32_t s,d;uint8_t z=0,p=6;uint16_t l;}ph;ph.s=src;ph.d=dst;ph.l=htons((uint16_t)sl);std::vector<uint8_t>buf(sizeof(ph)+sl);memcpy(buf.data(),&ph,sizeof(ph));memcpy(buf.data()+sizeof(ph),seg,sl);return c_inet_cksum(buf.data(),buf.size());}

const char* client_state_str(ClientState s){switch(s){case ClientState::IDLE:return"IDLE";case ClientState::SYN_SENT:return"SYN_SENT";case ClientState::ESTABLISHED:return"ESTABLISHED";case ClientState::FIN_WAIT_1:return"FIN_WAIT_1";case ClientState::FIN_WAIT_2:return"FIN_WAIT_2";case ClientState::TIME_WAIT:return"TIME_WAIT";case ClientState::CLOSED:return"CLOSED";default:return"?";}}

TcpClient::TcpClient(uint32_t li,uint32_t ri,uint16_t lp,uint16_t rp,SendFn2 s,ResponseFn r):local_ip_(li),remote_ip_(ri),local_port_(lp),remote_port_(rp),send_(std::move(s)),on_response_(std::move(r)){srand((unsigned)time(nullptr));iss_=(uint32_t)rand();}

void TcpClient::connect(){snd_nxt_=iss_;snd_una_=iss_;state_=ClientState::SYN_SENT;std::cout<<"[client] sending SYN\n";build_and_send(TF_SYN);}

bool TcpClient::handle_packet(uint8_t*pkt,size_t len){
    if(len<sizeof(CIPHdr))return false;
    auto*ip=(CIPHdr*)pkt;
    if(ip->protocol!=6)return false;
    uint8_t ihl=ip->ihl_bytes();
    if(len<ihl+sizeof(CTCPHdr))return false;
    auto*tcp=(CTCPHdr*)(pkt+ihl);
    if(ntohs(tcp->src_port)!=remote_port_)return false;
    uint8_t flags=tcp->flags;
    uint32_t seg_seq=ntohl(tcp->seq),seg_ack=ntohl(tcp->ack_num);
    uint8_t th=tcp->header_len();
    size_t pl=(len>ihl+th)?len-ihl-th:0;
    const uint8_t*payload=pkt+ihl+th;
    std::cout<<"[client] "<<client_state_str(state_)<<"  flags=";
    if(flags&TF_SYN)std::cout<<"S";if(flags&TF_ACK)std::cout<<"A";if(flags&TF_FIN)std::cout<<"F";if(flags&TF_RST)std::cout<<"R";if(flags&TF_PSH)std::cout<<"P";
    std::cout<<"  seq="<<seg_seq<<"  payload="<<pl<<"B\n";
    switch(state_){
    case ClientState::SYN_SENT:
        if((flags&TF_SYN)&&(flags&TF_ACK)&&seg_ack==snd_nxt_){
            snd_una_=seg_ack;rcv_nxt_=seg_seq+1;state_=ClientState::ESTABLISHED;
            std::cout<<"[client] *** ESTABLISHED — sending HTTP GET ***\n";
            send_ack();
            std::string req="GET / HTTP/1.0\r\nHost: 10.0.0.2:9090\r\nConnection: close\r\n\r\n";
            build_and_send(TF_ACK|TF_PSH,(const uint8_t*)req.data(),req.size());
        }
        break;
    case ClientState::ESTABLISHED:
        if(flags&TF_ACK)snd_una_=seg_ack;
        if(pl>0){rcv_nxt_+=(uint32_t)pl;response_buf_.append((const char*)payload,pl);send_ack();}
        if(flags&TF_FIN){
            rcv_nxt_++;send_ack();
            std::cout<<"\n[client] ====== HTTP RESPONSE ======\n";
            auto pos=response_buf_.find("\r\n\r\n");
            if(pos!=std::string::npos)on_response_(response_buf_.substr(pos+4));
            else on_response_(response_buf_);
            std::cout<<"[client] ============================\n\n";
            state_=ClientState::CLOSED;
        }
        break;
    default:break;
    }
    return true;
}

void TcpClient::build_and_send(uint8_t flags,const uint8_t*data,size_t dlen){
    size_t total=sizeof(CIPHdr)+sizeof(CTCPHdr)+dlen;
    std::vector<uint8_t>buf(total,0);
    auto*ip=(CIPHdr*)buf.data();auto*tcp=(CTCPHdr*)(buf.data()+sizeof(CIPHdr));
    ip->version_ihl=0x45;ip->total_len=htons((uint16_t)total);ip->ttl=64;ip->protocol=6;ip->src_ip=local_ip_;ip->dst_ip=remote_ip_;ip->checksum=0;ip->checksum=c_inet_cksum(ip,sizeof(CIPHdr));
    tcp->src_port=htons(local_port_);tcp->dst_port=htons(remote_port_);tcp->seq=htonl(snd_nxt_);tcp->ack_num=htonl(rcv_nxt_);tcp->data_off=0x50;tcp->flags=flags;tcp->window=htons(snd_wnd_);tcp->checksum=0;
    if(data&&dlen)memcpy(buf.data()+sizeof(CIPHdr)+sizeof(CTCPHdr),data,dlen);
    size_t tl=sizeof(CTCPHdr)+dlen;
    tcp->checksum=c_tcp_cksum(local_ip_,remote_ip_,(uint8_t*)tcp,tl);
    if(flags&TF_SYN)snd_nxt_++;if(flags&TF_FIN)snd_nxt_++;snd_nxt_+=(uint32_t)dlen;
    send_(buf.data(),buf.size());
}
void TcpClient::send_ack(){build_and_send(TF_ACK);}
void TcpClient::send_fin(){build_and_send(TF_FIN|TF_ACK);}
