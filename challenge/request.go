package challenge

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/rfc792/socr-network/challenge/proto"

	"github.com/rfc792/socr-network/utils"
)

func sendRQF(conn net.Conn, id [64]byte, discovery bool) error {
	pkt := &proto.Packet{
		Type:        proto.TypeRQF,
		ID:          id,
		IsDiscovery: discovery,
	}

	rqf, err := pkt.Build()
	if err != nil {
		return fmt.Errorf("packet build error: %w", err)
	}

	err = utils.WriteAll(conn, rqf)
	if err != nil {
		return fmt.Errorf("write error: %w", err)
	}

	return nil
}

// request ps challenge
func Request(addr string, pubKey ed25519.PublicKey, discovery bool) ([64]byte, uint16, error) {
	conn, err := net.Dial("udp", fmt.Sprintf("%s:2222", addr))
	if err != nil {
		return [64]byte{}, 0, fmt.Errorf("udp dial error: %w", err)
	}
	defer conn.Close()

	id := [64]byte{}
	for {
		rand.Read(id[:])
		err = sendRQF(conn, id, discovery)
		if err != nil {
			return [64]byte{}, 0, fmt.Errorf("send RQF error: %w", err)
		}

		buf := make([]byte, 128)
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			return [64]byte{}, 0, fmt.Errorf("read error: %w", err)
		}

		pkt, err := proto.Parse(buf[:n])
		if err != nil {
			return [64]byte{}, 0, fmt.Errorf("protocol parse error: %w", err)
		}

		if pkt.Type == proto.TypeUIF {
			continue
		} else if pkt.Type != proto.TypeRPF {
			return [64]byte{}, 0, fmt.Errorf("breaked protocol")
		}

		// [listen port:2][id:64]
		data := make([]byte, 66)
		binary.BigEndian.PutUint16(data, pkt.ListenPort)
		copy(data[2:], id[:])

		if !ed25519.Verify(pubKey, data, pkt.Signature[:]) {
			return [64]byte{}, 0, fmt.Errorf("invalid signature")
		}

		return id, pkt.ListenPort, nil
	}
}
