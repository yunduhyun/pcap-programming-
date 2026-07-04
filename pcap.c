#include <stdio.h>
#include <string.h>
#include <ctype.h> //isprint() 사용을 위해..
#include <pcap.h>
#include <arpa/inet.h>
#include "myheader.h"

void parse_ethernet(const u_char *packet){
  struct ethheader *eth = (struct ethheader *)packet;

  printf("\n ======= [L2] Ethernet Header ======= \n");
  printf("Src  MAC : %02X:%02X:%02X:%02X:%02X:%02X\n"
    ,eth->ether_shost[0],eth->ether_shost[1],eth->ether_shost[2],
    eth->ether_shost[3],eth->ether_shost[4],eth->ether_shost[5]);
  
  printf("Dest MAC : %02X:%02X:%02X:%02X:%02X:%02X\n\n"
    ,eth->ether_dhost[0],eth->ether_dhost[1],eth->ether_dhost[2],
    eth->ether_dhost[3],eth->ether_dhost[4],eth->ether_dhost[5]);
}

int parse_ip(const u_char *packet){
  // +ethernet header(14) 
  struct ipheader *ip = (struct ipheader *)(packet + 14);

  printf(" ========== [L3] IP header ==========\n");
  printf("Src  IP : %s\n",inet_ntoa(ip->iph_sourceip));
  printf("Dest IP : %s\n\n",inet_ntoa(ip->iph_destip));

  return ip->iph_ihl * 4;
}

int parse_tcp(const u_char *packet, int ip_len){
  // ethernet(14) + IPheader length
  struct tcpheader *tcp = (struct tcpheader *)(packet + 14 + ip_len);

  printf(" ========= [L4] TCP header =========\n");
  printf("Src  Port : %d\n",ntohs(tcp->tcp_sport));
  printf("Dest Port : %d\n\n",ntohs(tcp->tcp_dport));

  return TH_OFF(tcp) * 4;
}

void parse_payload(const u_char *packet, int ip_len, int tcp_len, int total_len ){
  // 헤더의 총 길이 
  int header_len = 14 + ip_len + tcp_len;

  // 순수 데이터의 길이 
  int payload_len = total_len - header_len;

  const u_char *payload = packet + header_len;

  // 데이터가 1바이트라도 존재한다면 
  if(payload_len > 0){
    // HTTP 메서드 확인 (GET, POST)
    if(strncmp((const char *)payload, "GET", 3) == 0 
    || strncmp((const char *)payload, "POST", 4) == 0
    || strncmp((const char *)payload, "HTTP", 4) == 0){
      printf("\n HTTP Message : ");

      for(int i = 0; i < payload_len; i++){
        if(isprint(payload[i]) || payload[i] == '\n' || payload[i] == '\r'){
          putchar(payload[i]);
        }else{
          putchar('.');
        }
      }
    }
  }
}

void packet_handler(u_char *args, const struct pcap_pkthdr *pkthdr, const u_char *packet){
  printf("\n=== packet captured (length: %d bytes)===\n", pkthdr->len);

  // analyze ethernet
  parse_ethernet(packet);
  struct ethheader * eth = (struct ethheader *)packet;

  // 네트워크 바이트 순서로 저장된 2바이트 값을 현재 컴퓨터의 바이트 순서로 바꿔주는 함수
  // type은 2바이트로, IP = 0x0800, ARP = 0x0806등등..
  if(ntohs(eth->ether_type) == 0x0800){
    int ip_len = parse_ip(packet);

    // ethernet header는 14바이트 따라서 14칸을 이동해야 IP헤더 주소이다
    struct ipheader *ip = (struct ipheader*)(packet + 14);

    // TCP Protocol version = 6
    if(ip->iph_protocol == 6){
      int tcp_len = parse_tcp(packet, ip_len);
      parse_payload(packet, ip_len, tcp_len, pkthdr->caplen);
    }else{
      printf(" === [L4] Not TCP Packet (Protocol : %d) === \n\n",ip->iph_protocol);
    }
  } else{
    printf(" === [L3] Not IPv4 Packet (Type: 0x%04X) === \n\n",ntohs(eth->ether_type));
  }
}


// argc : 단어 개수 
// argv : 실제로 입력한 글자를 담고 있는 배열 
// ./dump etc -> argc = 2, 
// //argv[0] = ./dump, argv[1] = eth0 
int main(int argc, char *argv[]){
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *handle;

  if (argc != 2){
    printf("사용법 : %s <네트워크 인터페이스(예: eth0)>\n", argv[0]);
    return 1;
  }

  char *dev = argv[1]; // 인터페이스 받기 

  // pcap_t *pcap_open_live(const char *device, int snaplen, int promisc, int to_ms, char *errbuf);
  /*
    device : 네트워크 인터페이스 이름 
    snaplen : 캡처할 패킷의 최대 길기
    promisc : 프로미시스 모드 On/Off 여부 정수로 
    to_ms : 몇초동안 안들어오면 끌까 보통 1000 (1초)
    errbuf : 에러 메시지 저장할 문자열
  */
  handle = pcap_open_live(dev,BUFSIZ,1,1000,errbuf);
  if(handle == NULL){
    fprintf(stderr,"Couldn't open device %s: %s\n", dev,errbuf);
    return 2;
  }

  printf("[%s] interface starting capturing packet\n",dev);

  //패킷 1개만 잡고 종료
  //int pcap_loop(pcap_t *p, int cnt, pcap_handler callback, u_char *user);
  // 
  pcap_loop(handle, 30, packet_handler, NULL);

  pcap_close(handle);
  return 0;
}