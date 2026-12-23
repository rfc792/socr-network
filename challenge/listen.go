package challenge

import (
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"net"

	"github.com/rfc792/socr-network/challenge/proto"
	"github.com/rfc792/socr-network/transport"
)

func newPacket(conn net.PacketConn, buf []byte, addr net.Addr, port uint16, privKey ed25519.PrivateKey) error {
	pkt, err := proto.Parse(buf)
	if err != nil {
		return fmt.Errorf("proto parse error: %w", err)
	}

	if pkt.Type != proto.TypeRQF {
		return fmt.Errorf("the type is not RQF: %d", pkt.Type)
	}

	resp := &proto.Packet{}
	if transport.NewSession(pkt.ID, pkt.IsDiscovery) {
		// [listen port:2][id:64]
		data := make([]byte, 66)
		binary.BigEndian.PutUint16(data, port)
		copy(data[2:], pkt.ID[:])

		signature := [64]byte{}
		copy(signature[:], ed25519.Sign(privKey, data))

		resp.Type = proto.TypeRPF
		resp.ListenPort = port
		resp.Signature = signature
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

func Listen(port uint16, privKey ed25519.PrivateKey) error {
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

		go newPacket(conn, tmpBuf, addr, port, privKey)
	}
}
