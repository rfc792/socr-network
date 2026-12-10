package challenge

import (
	"crypto/rand"
	"fmt"
	"net"
	"socr/challenge/proto"
	"time"
)

func sendRQF(conn net.Conn, id [64]byte) error {
	pkt := &proto.Packet{
		Type: proto.TypeRQF,
		ID:   id,
	}

	rqf, err := pkt.Build()
	if err != nil {
		return fmt.Errorf("packet build error: %w", err)
	}

	_, err = conn.Write([]byte(rqf))
	if err != nil {
		return fmt.Errorf("write error: %w", err)
	}

	return nil
}

// request ps challenge
func Request(addr string) error {
	conn, err := net.Dial("udp", fmt.Sprintf("%s:2222", addr))
	if err != nil {
		return fmt.Errorf("udp dial error: %w", err)
	}
	defer conn.Close()

	id := [64]byte{}
	for {
		rand.Read(id[:])
		err = sendRQF(conn, id)
		if err != nil {
			return fmt.Errorf("send RQF error: %w", err)
		}

		buf := make([]byte, 128)
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			return fmt.Errorf("read error: %w", err)
		}

		pkt, err := proto.Parse(buf[:n])
		if err != nil {
			return fmt.Errorf("protocol parse error: %w", err)
		}

		if pkt.Type == proto.TypeUIF {
			continue
		} else if pkt.Type != proto.TypeRPF {
			return fmt.Errorf("breaked protocol")
		}

		break
	}

	return nil
}
