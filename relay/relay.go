package relay

import (
	"fmt"
	"io"
	"net"
	"socr/utils"
	"time"
)

type Config struct {
	SAddr   string // ps or cr
	TCPPort uint16
}

func (cfg *Config) newTCPConnection(client net.Conn) {
	defer client.Close()

	server, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", cfg.SAddr, cfg.TCPPort), 10*time.Second)
	if err != nil {
		return
	}
	defer server.Close()

	go io.Copy(client, server)
	io.Copy(server, client)
}

func (cfg *Config) initTCPRelay(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}

		go cfg.newTCPConnection(conn)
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

func (cfg *Config) initUDPRelay(conn net.PacketConn) {
	buf := make([]byte, 256)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			continue
		}

		tmp := make([]byte, n)
		copy(tmp, buf[:n])

		go cfg.newUDPConnection(conn, tmp, addr)
	}
}

func (cfg *Config) Start() error {
	tcpLn, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", cfg.TCPPort))
	if err != nil {
		return fmt.Errorf("tcp listen error: %w", err)
	}

	udpConn, err := net.ListenPacket("udp", "0.0.0.0:2222")
	if err != nil {
		tcpLn.Close()
		return fmt.Errorf("udp listen packet error: %w", err)
	}

	go cfg.initTCPRelay(tcpLn)
	go cfg.initUDPRelay(udpConn)

	return nil
}
