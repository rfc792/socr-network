package relay

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/rfc792/socr-network/utils"
)

type Config struct {
	SAddr   string // ps or cr
	TCPPort uint16
}

func waitingTCPClose(ctx context.Context, server net.Conn, client net.Conn) {
	<-ctx.Done()
	server.Close()
	client.Close()
}

func (cfg *Config) newTCPConnection(ctx context.Context, client net.Conn) {
	defer client.Close()

	server, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", cfg.SAddr, cfg.TCPPort), 10*time.Second)
	if err != nil {
		return
	}
	defer server.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	go waitingTCPClose(ctx, server, client)

	go io.Copy(client, server)
	io.Copy(server, client)
}

func (cfg *Config) initTCPRelay(ctx context.Context, ln net.Listener) {
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}

			continue
		}

		go cfg.newTCPConnection(ctx, conn)
	}
}

func (cfg *Config) newUDPConnection(conn net.PacketConn, data []byte, addr net.Addr) {
	server, err := net.DialTimeout("udp", fmt.Sprintf("%s:2222", cfg.SAddr), 5*time.Second)
	if err != nil {
		return
	}
	defer server.Close()

	err = utils.WriteAll(server, data)
	if err != nil {
		return
	}

	buf := make([]byte, 256)
	server.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := server.Read(buf)
	if err != nil {
		return
	}

	_, err = conn.WriteTo(buf[:n], addr)
	if err != nil {
		return
	}
}

func (cfg *Config) initUDPRelay(ctx context.Context, conn net.PacketConn) {
	buf := make([]byte, 256)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}

			continue
		}

		tmp := make([]byte, n)
		copy(tmp, buf[:n])

		go cfg.newUDPConnection(conn, tmp, addr)
	}
}

func waitingCancel(ctx context.Context, tcpLn net.Listener, udpConn net.PacketConn) {
	<-ctx.Done()
	tcpLn.Close()
	udpConn.Close()
}

func (cfg *Config) Start() (context.CancelFunc, error) {
	tcpLn, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", cfg.TCPPort))
	if err != nil {
		return nil, fmt.Errorf("tcp listen error: %w", err)
	}

	udpConn, err := net.ListenPacket("udp", "0.0.0.0:2222")
	if err != nil {
		tcpLn.Close()
		return nil, fmt.Errorf("udp listen packet error: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go waitingCancel(ctx, tcpLn, udpConn)

	go cfg.initTCPRelay(ctx, tcpLn)
	go cfg.initUDPRelay(ctx, udpConn)

	return cancel, nil
}
