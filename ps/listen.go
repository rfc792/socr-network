package ps

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"socr/transport"
	"socr/transport/proto"
	"time"
)

const (
	ListenPort = 8080
)

func newConnection(conn net.Conn) {
	defer conn.Close()

	buf := make([]byte, 65)
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, err := io.ReadFull(conn, buf)
	if err != nil {
		return
	}
	conn.SetDeadline(time.Time{})

	pkt, err := proto.Parse(buf)
	if err != nil {
		return
	}

	if pkt.Type != proto.TypeIF {
		return
	}

	sess := transport.FindSession(pkt.ID)
	if sess == nil {
		return
	}

	sess.Conn = conn
	sess.Reader = bufio.NewReader(conn)

	sess.ConnectedMu.Lock()
	sess.Connected = true
	sess.ConnectedMu.Unlock()

	sess.StartReader()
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
