#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/ip_icmp.h>

#include "icmp_filter.h"

static int s = 0;
static uint8_t buf[sizeof(struct icmphdr)];

static uint16_t checksum(uint8_t *buf, size_t len) {
    unsigned int sum = 0;
    if (len%2 != 0) {
        sum += (buf[len-1]<<8);
    }
    
    for (int i = 0; i+1 < len; i += 2) {
        sum += (buf[i] << 8) | buf[i + 1];
    }

    while (sum >> 16) {
        sum = (sum&0xFFFF)+(sum >> 16);
    }

    return ~sum;
}

static void send_icmp_request(uint32_t addr) {
    struct sockaddr_in sin = {0};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(addr);

    sendto(s, buf, sizeof(struct icmphdr), 0, (struct sockaddr *)&sin, sizeof(sin));
}

static void start_icmp_scan(uint32_t ip, uint8_t cidr, unsigned int delay) {
    if (cidr > 32) return; // invalid cidr

    uint32_t mask = cidr;
    if (mask != 0) {
        mask = (~0 << (32-mask));
    }

    uint32_t end = ip | ~mask;
    for (uint64_t ci = ip & mask; ci <= end; ci++) {
        send_icmp_request((uint32_t)ci);
        usleep(delay);
    }
}

static void start_icmp_filter(uint32_t *ips, uint8_t *cidrs, size_t length, unsigned int delay) {
    struct icmphdr *icmph = (struct icmphdr *)buf;
    icmph->type = ICMP_ECHO;
    icmph->un.echo.id = htons(2222);
    icmph->un.echo.sequence = htons(2222);
    icmph->checksum = htons(checksum(buf, sizeof(struct icmphdr)));

    for (int i = 0; i < length; i++) {
        start_icmp_scan(ips[i], cidrs[i], delay);
        usleep(delay);
    }
}

int init_icmp_filter(uint32_t *ips, uint8_t *cidrs, size_t length, unsigned int delay) {
    s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (s < 0) return -1;
    
    int pid = fork();
    if (pid == 0) {
        start_icmp_filter(ips, cidrs, length, delay);
        close(s);
        _exit(0);
    }

    close(s);
    return pid;
}