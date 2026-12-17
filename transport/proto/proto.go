package proto

const (
	TypeIF    = 0x00
	TypeSDF   = 0x01
	TypeDRCF  = 0x02
	TypeRSTRK = 0x03
)

type Packet struct {
	Type uint8
	ID   [64]byte

	Data       []byte
	Hash       []byte   // SHA-256 hash
	RestoreKey [48]byte // encrypted restore key
}
