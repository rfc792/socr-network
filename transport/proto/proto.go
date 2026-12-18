package proto

const (
	TypeIF    = 0x00
	TypeSDF   = 0x01
	TypeDRCF  = 0x02
	TypeRSTRK = 0x03
	TypeRSTRQ = 0x04
)

type Packet struct {
	Type uint8
	ID   [64]byte

	Data       []byte
	Hash       []byte   // SHA-256 hash
	RestoreKey [48]byte // encrypted restore key
	Signature  [64]byte // id's ed25519 signature for restore packet
	TimeStamp  uint64   // UTC timestamp
}
