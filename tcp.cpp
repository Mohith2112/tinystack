#include "tcp.hpp"
#include <iostream>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <vector>
#include <arpa/inet.h>
#include <netinet/in.h>

static constexpr uint8_t TF_FIN=0x01,TF_SYN=0x02,TF_PSH=0x08,TF_ACK=0x10;

#pragma pack(push,1)
struct IPHdr{
    uint8_t  version_ihl=0x45,dscp=0;
    uint16_t total_len=0,id=0,flags_frag=0;
    uint8_t  ttl=64,protocol=6;
    uint16_t checksum=0;
    uint32_t src_ip=0,dst_ip=0;
    uint8_t ihl_bytes()const{return(version_ihl&0xF)*4;}
};
struct TCPHdr{
    uint16_t src_port=0,dst_port=0;
    uint32_t seq=0,ack_num=0;
    uint8_t  data_off=0x50,flags=0;
    uint16_t window=0,checksum=0,urgent=0;
    uint8_t header_len()const{return(data_off>>4)*4;}
};
#pragma pack(pop)

static uint16_t inet_cksum(const void*data,size_t len){
    const uint16_t*p=(const uint16_t*)data;
    uint32_t s=0;
    while(len>1){s+=*p++;len-=2;}
    if(len)s+=*(const uint8_t*)p;
    while(s>>16)s=(s&0xFFFF)+(s>>16);
    return(uint16_t)~s;
}

static uint16_t tcp_checksum(uint32_t src,uint32_t dst,const uint8_t*seg,size_t sl){
    struct{uint32_t s,d;uint8_t z=0,p=6;uint16_t l;}ph;
    ph.s=src;ph.d=dst;ph.l=htons((uint16_t)sl);
    std::vector<uint8_t>buf(sizeof(ph)+sl);
    memcpy(buf.data(),&ph,sizeof(ph));
    memcpy(buf.data()+sizeof(ph),seg,sl);
    return inet_cksum(buf.data(),buf.size());
}

const char* tcp_state_str(TcpState s){
    switch(s){
        case TcpState::CLOSED:       return "CLOSED";
        case TcpState::LISTEN:       return "LISTEN";
        case TcpState::SYN_RECEIVED: return "SYN_RECEIVED";
        case TcpState::ESTABLISHED:  return "ESTABLISHED";
        case TcpState::FIN_WAIT_1:   return "FIN_WAIT_1";
        case TcpState::FIN_WAIT_2:   return "FIN_WAIT_2";
        case TcpState::TIME_WAIT:    return "TIME_WAIT";
        case TcpState::CLOSE_WAIT:   return "CLOSE_WAIT";
        case TcpState::LAST_ACK:     return "LAST_ACK";
        default:                     return "?";
    }
}

TcpStack::TcpStack(uint32_t li,uint16_t lp,SendFn s,DataFn d)
    :local_ip_(li),listen_port_(lp),send_(std::move(s)),on_data_(std::move(d))
{srand((unsigned)time(nullptr));}

bool TcpStack::handle_packet(uint8_t*pkt,size_t len){
    if(len<sizeof(IPHdr))return false;
    auto*ip=(IPHdr*)pkt;
    if(ip->protocol!=6)return false;
    uint8_t ihl=ip->ihl_bytes();
    if(len<(size_t)(ihl+sizeof(TCPHdr)))return false;
    auto*tcp=(TCPHdr*)(pkt+ihl);
    uint16_t dport=ntohs(tcp->dst_port);
    uint16_t sport=ntohs(tcp->src_port);
    if(dport!=listen_port_)return false;
    size_t tl=len-ihl;
    TcpKey key{ip->src_ip,tcp->src_port,tcp->dst_port};
    auto it=conns_.find(key);
    if(it==conns_.end()){
        if(!(tcp->flags&TF_SYN))return false;
        TcpConn conn;
        conn.local_ip=ip->dst_ip;conn.remote_ip=ip->src_ip;
        conn.local_port=dport;conn.remote_port=sport;
        conn.state=TcpState::LISTEN;conn.iss=(uint32_t)rand();
        conns_[key]=conn;it=conns_.find(key);
    }
    handle_segment(it->second,pkt,len,(uint8_t*)tcp,tl);
    return true;
}

void TcpStack::handle_segment(TcpConn&conn,uint8_t*,size_t,uint8_t*tcp_seg,size_t tcp_len){
    auto*tcp=(TCPHdr*)tcp_seg;
    uint8_t flags=tcp->flags;
    uint32_t seg_seq=ntohl(tcp->seq),seg_ack=ntohl(tcp->ack_num);
    uint8_t th=tcp->header_len();
    const uint8_t*payload=tcp_seg+th;
    size_t pl=(tcp_len>th)?tcp_len-th:0;
    std::cout<<"[tcp] "<<tcp_state_str(conn.state)<<"  flags=";
    if(flags&TF_SYN)std::cout<<"S";
    if(flags&TF_ACK)std::cout<<"A";
    if(flags&TF_FIN)std::cout<<"F";
    if(flags&TF_PSH)std::cout<<"P";
    std::cout<<"  seq="<<seg_seq<<"  ack="<<seg_ack<<"  payload="<<pl<<"B\n";
    switch(conn.state){
    case TcpState::LISTEN:
        if(flags&TF_SYN){
            conn.irs=seg_seq;conn.rcv_nxt=seg_seq+1;
            conn.snd_nxt=conn.iss;conn.snd_una=conn.iss;
            conn.snd_wnd=ntohs(tcp->window);
            conn.state=TcpState::SYN_RECEIVED;
            send_syn_ack(conn);
        }
        break;
    case TcpState::SYN_RECEIVED:
        if((flags&TF_ACK)&&!(flags&TF_SYN)&&seg_ack==conn.snd_nxt){
            conn.snd_una=seg_ack;
            conn.state=TcpState::ESTABLISHED;
            std::cout<<"[tcp] *** ESTABLISHED ***\n";
        }
        break;
    case TcpState::ESTABLISHED:
        conn.snd_wnd=ntohs(tcp->window);
        if(flags&TF_ACK)conn.snd_una=seg_ack;
        if(pl>0&&seg_seq==conn.rcv_nxt){
            conn.rcv_nxt+=(uint32_t)pl;
            conn.recv_buf.insert(conn.recv_buf.end(),payload,payload+pl);
            if(on_data_)on_data_(conn,payload,pl,*this);
            send_ack(conn);
        }
        if(flags&TF_FIN){
            conn.rcv_nxt++;
            conn.state=TcpState::LAST_ACK;
            send_ack(conn);
            send_fin_ack(conn);
        }
        break;
    case TcpState::LAST_ACK:
        if(flags&TF_ACK){conn.state=TcpState::CLOSED;std::cout<<"[tcp] CLOSED\n";}
        break;
    default:break;
    }
}

void TcpStack::build_and_send(TcpConn&conn,uint8_t flags,const uint8_t*data,size_t dlen){
    size_t total=sizeof(IPHdr)+sizeof(TCPHdr)+dlen;
    std::vector<uint8_t>buf(total,0);
    auto*ip=(IPHdr*)buf.data();
    auto*tcp=(TCPHdr*)(buf.data()+sizeof(IPHdr));
    ip->version_ihl=0x45;ip->total_len=htons((uint16_t)total);
    ip->ttl=64;ip->protocol=6;
    ip->src_ip=conn.local_ip;ip->dst_ip=conn.remote_ip;
    ip->checksum=0;ip->checksum=inet_cksum(ip,sizeof(IPHdr));
    tcp->src_port=htons(conn.local_port);
    tcp->dst_port=htons(conn.remote_port);
    tcp->seq=htonl(conn.snd_nxt);
    tcp->ack_num=htonl(conn.rcv_nxt);
    tcp->data_off=0x50;tcp->flags=flags;
    tcp->window=htons((uint16_t)conn.rcv_wnd);
    tcp->checksum=0;
    if(data&&dlen)memcpy(buf.data()+sizeof(IPHdr)+sizeof(TCPHdr),data,dlen);
    size_t tl=sizeof(TCPHdr)+dlen;
    tcp->checksum=tcp_checksum(conn.local_ip,conn.remote_ip,(uint8_t*)tcp,tl);
    if(flags&TF_SYN)conn.snd_nxt++;
    if(flags&TF_FIN)conn.snd_nxt++;
    conn.snd_nxt+=(uint32_t)dlen;
    send_(buf.data(),buf.size());
}

void TcpStack::send_syn_ack(TcpConn&c){std::cout<<"[tcp] sending SYN-ACK\n";build_and_send(c,TF_SYN|TF_ACK,nullptr,0);}
void TcpStack::send_ack(TcpConn&c){build_and_send(c,TF_ACK,nullptr,0);}
void TcpStack::send_fin_ack(TcpConn&c){std::cout<<"[tcp] sending FIN-ACK\n";build_and_send(c,TF_FIN|TF_ACK,nullptr,0);}
void TcpStack::send_data(TcpConn&c,const uint8_t*d,size_t l){build_and_send(c,TF_ACK|TF_PSH,d,l);}
