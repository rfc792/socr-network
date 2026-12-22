package proto

import (
	"encoding/binary"
	"fmt"
)

// [magic number:4][type:1][discovery:1][id:64]
func (pkt *Packet) buildRQF() ([]byte, error) {
	buf := make([]byte, 70)
	binary.BigEndian.PutUint32(buf[0:], magicNumber)
	buf[4] = pkt.Type

	if pkt.IsDiscovery {
		buf[5] = 1
	} else {
		buf[5] = 0
	}

	copy(buf[6:], pkt.ID[:])

	return buf, nil
}

// [magic number:4][type:1][id:64]
func (pkt *Packet) buildUIF() ([]byte, error) {
	buf := make([]byte, 69)
	binary.BigEndian.PutUint32(buf[0:], magicNumber)
	buf[4] = pkt.Type
	copy(buf[5:], pkt.ID[:])

	return buf, nil
}

// [magic number:4][type:1][listen port:2][signature:64]
func (pkt *Packet) buildRPF() ([]byte, error) {
	buf := make([]byte, 71)
	binary.BigEndian.PutUint32(buf[0:], magicNumber)
	buf[4] = pkt.Type
	binary.BigEndian.PutUint16(buf[5:], pkt.ListenPort)
	copy(buf[7:], pkt.Signature[:])

	return buf, nil
}

func (pkt *Packet) Build() ([]byte, error) {
	switch pkt.Type {
	case TypeRQF:
		return pkt.buildRQF()
	case TypeRPF:
		return pkt.buildRPF()
	case TypeUIF:
		return pkt.buildUIF()
	}

	return nil, fmt.Errorf("unknown type: %d", pkt.Type)
}
