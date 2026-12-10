package challenge

import (
	"fmt"
	"net"
	"socr/challenge/proto"
	"socr/transport"
)

func newPacket(conn net.PacketConn, buf []byte, addr net.Addr, port uint16) error {
	pkt, err := proto.Parse(buf)
	if err != nil {
		return fmt.Errorf("proto parse error: %w", err)
	}

	if pkt.Type != proto.TypeRQF {
		return fmt.Errorf("the type is not RQF: %d", pkt.Type)
	}

	resp := &proto.Packet{}
	if transport.NewSession(pkt.ID) {
		resp.Type = proto.TypeRPF
		resp.ListenPort = port
	} else {
		resp.Type = proto.TypeUIF
		resp.ID = pkt.ID
	}

	data, err := resp.Build()
	if err != nil {
		return fmt.Errorf("resp build error: %w", err)
	}

	_, err = conn.WriteTo(data, addr)
	if err != nil {
		return fmt.Errorf("writeto error: %w", err)
	}

	return nil
}

func Listen(port uint16) error {
	conn, err := net.ListenPacket("udp", "0.0.0.0:2222")
	if err != nil {
		return fmt.Errorf("listen packet error: %w", err)
	}
	defer conn.Close()

	buf := make([]byte, 256)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil || n <= 0 {
			continue
		}

		tmpBuf := make([]byte, n)
		copy(tmpBuf, buf)

		go newPacket(conn, tmpBuf, addr, port)
	}
}
