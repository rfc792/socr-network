#ifndef ICMP_FILTER_H
#define ICMP_FILTER_H

#include <unistd.h>
#include <stdint.h>

int init_icmp_filter(uint32_t *ips, uint8_t *cidrs, size_t length);

#endif