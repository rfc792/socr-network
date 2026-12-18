package proto

import (
	"encoding/binary"
	"fmt"
	"math"
)

// [type:1][id:64]
func parseIF(buf []byte) (*Packet, error) {
	if len(buf) != 65 {
		return nil, fmt.Errorf("invalid packet size: %d/65", len(buf))
	}

	pkt := &Packet{
		Type: buf[0],
	}

	copy(pkt.ID[:], buf[1:])
	return pkt, nil
}

// [type:1][data length:4][data:n+16]
func parseSDF(buf []byte) (*Packet, error) {
	if len(buf) <= 5 {
		return nil, fmt.Errorf("invalid packet size: %d/5+n", len(buf))
	}

	pkt := &Packet{
		Type: buf[0],
	}

	length := binary.BigEndian.Uint32(buf[1:])
	pkt.Data = make([]byte, length)
	copy(pkt.Data, buf[5:])
	return pkt, nil
}

// [type:1][data hash:32+16]
func parseDRCF(buf []byte) (*Packet, error) {
	if len(buf) != 33+16 {
		return nil, fmt.Errorf("invalid packet size: %d/33", len(buf))
	}

	pkt := &Packet{
		Type: buf[0],
		Hash: make([]byte, len(buf)-1),
	}
	copy(pkt.Hash, buf[1:])
	return pkt, nil
}

// restore key packet
// [type:1][public key:32+16]
func parseRSTRK(buf []byte) (*Packet, error) {
	if len(buf) != 49 {
		return nil, fmt.Errorf("invalid packet size: %d/49", len(buf))
	}

	pkt := &Packet{
		Type: buf[0],
	}
	copy(pkt.RestoreKey[:], buf[1:])

	return pkt, nil
}

// [type:1][id:64][timestamp:64][signature:64]
// offsets: 0~1, 1~65, 65~129, 129~193
func parseRSTRQ(buf []byte) (*Packet, error) {
	if len(buf) != 193 {
		return nil, fmt.Errorf("invalid packet size: %d/193", len(buf))
	}

	pkt := &Packet{
		Type: buf[0],
	}
	copy(pkt.ID[:], buf[1:65])
	copy(pkt.Signature[:], buf[129:193])
	pkt.TimeStamp = binary.BigEndian.Uint64(buf[65:129])
	if pkt.TimeStamp > math.MaxInt64 {
		return nil, fmt.Errorf("invalid timestamp: %d/%d", pkt.TimeStamp, math.MaxInt64)
	}

	return pkt, nil
}

func Parse(buf []byte) (*Packet, error) {
	if len(buf) < 1 {
		return nil, fmt.Errorf("invalid packet length: %d/1", len(buf))
	}

	switch buf[0] {
	case TypeIF:
		return parseIF(buf)
	case TypeSDF:
		return parseSDF(buf)
	case TypeDRCF:
		return parseDRCF(buf)
	case TypeRSTRK:
		return parseRSTRK(buf)
	case TypeRSTRQ:
		return parseRSTRQ(buf)
	}

	return nil, fmt.Errorf("unknown type: %d", buf[0])
}
