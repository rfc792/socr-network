package scanner

/*
#cgo CFLAGS: -O2 -Wall
#include "icmp_filter.h"
*/
import "C"
import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unsafe"
)

type Config struct {
	Rate       uint
	ICMPFilter bool
	CIDRs      []string
}

var (
	icmpFilterPID = 0
)

func ipv4ToUint32(ip string) (uint32, error) {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return 0, errors.New("invalid ipv4 format")
	}

	ipv4 := [4]uint32{}
	for i, part := range parts {
		p, err := strconv.Atoi(part)
		if err != nil {
			return 0, fmt.Errorf("atoi error: %w", err)
		} else if p < 0 || p > 255 {
			return 0, fmt.Errorf("invalid ipv4: %d/255", p)
		}

		ipv4[i] = uint32(p)
	}

	return ipv4[0]<<24 | ipv4[1]<<16 | ipv4[2]<<8 | ipv4[3], nil
}

func (cfg *Config) parseCIDRs() ([]uint32, []uint8, error) {
	if len(cfg.CIDRs) == 0 {
		return nil, nil, errors.New("invalid cidrs length")
	}

	ips := []uint32{}
	cidrs := []uint8{}
	for i, c := range cfg.CIDRs {
		parts := strings.Split(c, "/")
		if len(parts) != 2 {
			return nil, nil, fmt.Errorf("invalid cidr format: %s (0.0.0.0/32)", c)
		}

		ip, err := ipv4ToUint32(parts[0])
		if err != nil {
			return nil, nil, fmt.Errorf("ipv4 to uint32 error: %w", err)
		}

		ips[i] = ip

		ci, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, nil, fmt.Errorf("strconv error: %w", err)
		} else if ci > 32 {
			return nil, nil, fmt.Errorf("invalid cidr: %d/32", ci)
		}

		cidrs[i] = uint8(ci)
	}

	return ips, cidrs, nil
}

func (cfg *Config) Start() error {
	ips, cidrs, err := cfg.parseCIDRs()
	if err != nil {
		return fmt.Errorf("parse cidrs error: %w", err)
	}

	if cfg.ICMPFilter {
		pid := int(C.init_icmp_filter(
			(*C.uint32_t)(unsafe.Pointer(&ips[0])),
			(*C.uint8_t)(unsafe.Pointer(&cidrs[0])),
			C.size_t(len(ips)), C.uint(cfg.Rate),
		))
		if pid < 0 {
			return errors.New("init icmp filter error")
		}

		icmpFilterPID = pid
	}

	return nil
}
