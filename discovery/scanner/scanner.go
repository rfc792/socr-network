package scanner

/*
#cgo CFLAGS: -O2 -Wall
#include "icmp_filter.h"
*/
import "C"
import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/rfc792/socr-network/challenge"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type Config struct {
	Delay    uint
	CIDRs    []string
	ResultCh chan string
	PubKey   ed25519.PublicKey

	muPID         sync.Mutex
	icmpFilterPID int

	listenerCancel context.CancelFunc
}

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
	for _, c := range cfg.CIDRs {
		parts := strings.Split(c, "/")
		if len(parts) != 2 {
			return nil, nil, fmt.Errorf("invalid cidr format: %s (0.0.0.0/32)", c)
		}

		ip, err := ipv4ToUint32(parts[0])
		if err != nil {
			return nil, nil, fmt.Errorf("ipv4 to uint32 error: %w", err)
		}

		ips = append(ips, ip)

		ci, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, nil, fmt.Errorf("strconv error: %w", err)
		} else if ci > 32 || ci < 0 {
			return nil, nil, fmt.Errorf("invalid cidr: %d/32", ci)
		}

		cidrs = append(cidrs, uint8(ci))
	}

	return ips, cidrs, nil
}

func newIP(addr string, pubKey ed25519.PublicKey, resultCh chan string) {
	_, _, err := challenge.Request(addr, pubKey, true)
	if err != nil {
		return
	}

	resultCh <- addr
}

func waitingClose(ctx context.Context, conn *icmp.PacketConn) {
	<-ctx.Done()
	conn.Close()
}

func listenICMP(ctx context.Context, conn *icmp.PacketConn, pubKey ed25519.PublicKey, resultCh chan string) error {
	go waitingClose(ctx, conn)

	buf := make([]byte, 64)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			{
				n, src, err := conn.ReadFrom(buf)
				if err != nil {
					continue
				}

				icmpMsg, err := icmp.ParseMessage(1, buf[:n])
				if err != nil {
					continue
				}

				if icmpMsg.Type != ipv4.ICMPTypeEchoReply {
					continue
				} else if icmpMsg.Body.(*icmp.Echo).ID != 2222 {
					continue
				}

				go newIP(src.String(), pubKey, resultCh)
			}
		}
	}
}

func (cfg *Config) IsAlive() bool {
	cfg.muPID.Lock()
	defer cfg.muPID.Unlock()

	if cfg.icmpFilterPID <= 0 {
		return false
	}

	err := syscall.Kill(cfg.icmpFilterPID, 0)
	if err == nil {
		return true
	}

	return false
}

func (cfg *Config) Stop() error {
	cfg.muPID.Lock()
	defer cfg.muPID.Unlock()

	if cfg.icmpFilterPID <= 0 {
		return errors.New("icmp filter already killed or invalid pid")
	}

	cfg.listenerCancel()

	err := syscall.Kill(cfg.icmpFilterPID, syscall.SIGTERM)
	if err != nil {
		return fmt.Errorf("syscall kill error: %w", err)
	}

	_, err = syscall.Wait4(cfg.icmpFilterPID, nil, 0, nil)
	if err != nil {
		return fmt.Errorf("syscall wait4 error: %w", err)
	}

	cfg.icmpFilterPID = -1

	return nil
}

func (cfg *Config) Start() error {
	cfg.muPID.Lock()
	defer cfg.muPID.Unlock()

	if cfg.ResultCh == nil {
		return errors.New("invalid result channel")
	} else if cfg.icmpFilterPID > 0 {
		return errors.New("another scanner already running")
	}

	ips, cidrs, err := cfg.parseCIDRs()
	if err != nil {
		return fmt.Errorf("parse cidrs error: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cfg.listenerCancel = cancel

	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return fmt.Errorf("listen icmp packet error: %w", err)
	}

	go listenICMP(ctx, conn, cfg.PubKey, cfg.ResultCh)

	cfg.icmpFilterPID = int(C.init_icmp_filter(
		(*C.uint32_t)(unsafe.Pointer(&ips[0])),
		(*C.uint8_t)(unsafe.Pointer(&cidrs[0])),
		C.size_t(len(ips)), C.uint(cfg.Delay),
	))
	if cfg.icmpFilterPID < 0 {
		cfg.listenerCancel()
		return errors.New("init icmp filter error")
	}

	return nil
}
