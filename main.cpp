#include "tun.hpp"
#include "icmp.hpp"
#include "tcp.hpp"
#include "tcp_client.hpp"
#include <iostream>
#include <cstdint>
#include <cstring>
#include <csignal>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <vector>

static volatile bool running = true;
static void handle_sigint(int) { running = false; }
static uint32_t ip_from_str(const char*s){struct in_addr a{};inet_pton(AF_INET,s,&a);return a.s_addr;}

int main(){
    std::signal(SIGINT,handle_sigint);
    TunDevice tun("10.0.0.1","255.255.255.0");
    uint32_t server_ip=ip_from_str("10.0.0.1");
    uint32_t client_ip=ip_from_str("10.0.0.2");
    fcntl(tun.fd(), F_SETFL, O_NONBLOCK);

    std::vector<std::vector<uint8_t>> q;
    auto enqueue=[&](const uint8_t*pkt,size_t len){
        q.push_back(std::vector<uint8_t>(pkt,pkt+len));
    };

    TcpStack tcp_stack(server_ip,8080,
        [&](const uint8_t*pkt,size_t len){ enqueue(pkt,len); },
        [&](TcpConn&conn,const uint8_t*,size_t,TcpStack&stack){
            std::string resp=
                "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n"
                "<html><body><h1>Hello from tinystack!</h1>"
                "<p>TCP/IP stack written from scratch in C++.</p>"
                "</body></html>\r\n";
            stack.send_data(conn,(const uint8_t*)resp.data(),resp.size());
            stack.send_fin_ack(conn);
        }
    );

    TcpClient tcp_client(client_ip,server_ip,54321,8080,
        [&](const uint8_t*pkt,size_t len){ enqueue(pkt,len); },
        [](const std::string&response){
            std::cout<<"\n========= HTTP RESPONSE FROM TINYSTACK =========\n"
                     <<response
                     <<"================================================\n\n";
        }
    );

    std::cout<<"\n[*] tinystack up\n";
    std::cout<<"[*] server listening on 10.0.0.1:8080\n";
    std::cout<<"[*] client connecting from 10.0.0.2 -> 10.0.0.1:8080\n\n";
    tcp_client.connect();

    auto drain=[&](){
        int guard=0;
        while(!q.empty()&&guard++<200){
            auto pkt=q.front();q.erase(q.begin());
            if(!tcp_client.handle_packet(pkt.data(),pkt.size()))
                tcp_stack.handle_packet(pkt.data(),pkt.size());
        }
    };

    uint8_t buf[1500];
    while(running){
        drain();
        ssize_t n=tun.read_packet(buf,sizeof(buf));
        if(n>0){
            size_t rl=0;
            if(handle_icmp(buf,(size_t)n,rl)){tun.write_packet(buf,rl);continue;}
            if(!tcp_client.handle_packet(buf,(size_t)n))
                tcp_stack.handle_packet(buf,(size_t)n);
        }
        drain();
    }
    std::cout<<"\n[*] bye.\n";
    return 0;
}
