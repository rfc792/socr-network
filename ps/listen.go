package ps

import (
	"fmt"
	"net"
)

const (
	ListenPort = 8080
)

func newConnection(conn net.Conn) {
	defer conn.Close()
}

func Listen() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", ListenPort))
	if err != nil {
		return fmt.Errorf("listen error: %w", err)
	}
	defer ln.Close()

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}

		go newConnection(conn)
	}
}
