package transport

import (
	"bufio"
	"fmt"
	"net"
	"socr/transport/proto"
	"socr/utils"
)

func Connect(addr string, port uint16, id [64]byte) (*Session, error) {
	conn, err := net.Dial("tcp", fmt.Sprintf("%s:%d", addr, port))
	if err != nil {
		return nil, fmt.Errorf("dial error: %w", err)
	}

	pkt := &proto.Packet{
		Type: proto.TypeIF,
		ID:   id,
	}

	buf, err := pkt.Build()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("packet build error: %w", err)
	}

	err = utils.WriteAll(conn, buf)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("if packet write error: %w", err)
	}

	sess := &Session{
		Conn:      conn,
		Reader:    bufio.NewReader(conn),
		Connected: true,
	}

	go sess.StartReader()
	return sess, nil
}
