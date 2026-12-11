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

type HandlerFunc func(sess *transport.Session)

func newConnection(conn net.Conn, handler HandlerFunc) {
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
	} else if sess.IsConnected() {
		return
	}

	sess.Conn = conn
	sess.Reader = bufio.NewReader(conn)

	sess.ConnectedMu.Lock()
	sess.Connected = true
	sess.ConnectedMu.Unlock()

	go handler(sess)
	sess.StartReader()
}

func Listen(port uint16, handler HandlerFunc) error {
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return fmt.Errorf("listen error: %w", err)
	}
	defer ln.Close()

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}

		go newConnection(conn, handler)
	}
}
