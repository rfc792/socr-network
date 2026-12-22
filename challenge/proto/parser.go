package proto

import (
	"encoding/binary"
	"fmt"
)

// [magic number:4][type:1][discovery:1][id:64]
func (pkt *Packet) parseRQF(buf []byte) (*Packet, error) {
	if len(buf) != 70 {
		return nil, fmt.Errorf("invalid packet size: %d/70", len(buf))
	}

	pkt.IsDiscovery = buf[5] != 0
	copy(pkt.ID[:], buf[6:])

	return pkt, nil
}

// [magic number:4][type:1][id:64]
func (pkt *Packet) parseUIF(buf []byte) (*Packet, error) {
	if len(buf) != 69 {
		return nil, fmt.Errorf("invalid packet size: %d/69", len(buf))
	}

	copy(pkt.ID[:], buf[5:])

	return pkt, nil
}

// [magic number:4][type:1][listen port:2][signature:64]
func (pkt *Packet) parseRPF(buf []byte) (*Packet, error) {
	if len(buf) != 71 {
		return nil, fmt.Errorf("invalid packet size: %d/71", len(buf))
	}

	pkt.ListenPort = binary.BigEndian.Uint16(buf[5:])
	copy(pkt.Signature[:], buf[7:])

	return pkt, nil
}

// [magic number:4][type:1]...
func Parse(buf []byte) (*Packet, error) {
	if len(buf) < 5 {
		return nil, fmt.Errorf("invalid packet size: %d/5", len(buf))
	}

	magic := binary.BigEndian.Uint32(buf[0:])
	if magic != magicNumber {
		return nil, fmt.Errorf("invalid magic number: %d/%d", magic, magicNumber)
	}

	pkt := &Packet{
		Type: buf[4],
	}

	switch pkt.Type {
	case TypeRPF:
		return pkt.parseRPF(buf)
	case TypeRQF:
		return pkt.parseRQF(buf)
	case TypeUIF:
		return pkt.parseUIF(buf)
	}

	return nil, fmt.Errorf("unknown packet type: %d", pkt.Type)
}
