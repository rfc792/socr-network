package proto

import (
	"encoding/binary"
	"fmt"
)

// [type:1][id:64]
func (pkt *Packet) buildIF() ([]byte, error) {
	buf := make([]byte, 65)
	buf[0] = pkt.Type
	copy(buf[1:], pkt.ID[:])
	return buf, nil
}

// [type:1][data length:4][data:n+16]
func (pkt *Packet) buildSDF() ([]byte, error) {
	buf := make([]byte, 5+len(pkt.Data))
	buf[0] = pkt.Type
	binary.BigEndian.PutUint32(buf[1:], uint32(len(pkt.Data)))
	copy(buf[5:], pkt.Data)
	return buf, nil
}

// [type:1][hash:48]
func (pkt *Packet) buildDRCF() ([]byte, error) {
	buf := make([]byte, 33+16)
	buf[0] = pkt.Type
	copy(buf[1:], pkt.Hash)
	return buf, nil
}

// [type:1][public key:32+16]
func (pkt *Packet) buildRSTRK() ([]byte, error) {
	buf := make([]byte, 49)
	buf[0] = pkt.Type
	copy(buf[1:], pkt.RestoreKey[:])
	return buf, nil
}

func (pkt *Packet) Build() ([]byte, error) {
	switch pkt.Type {
	case TypeIF:
		return pkt.buildIF()
	case TypeSDF:
		return pkt.buildSDF()
	case TypeDRCF:
		return pkt.buildDRCF()
	case TypeRSTRK:
		return pkt.buildRSTRK()
	}

	return nil, fmt.Errorf("unknown type: %d", pkt.Type)
}
