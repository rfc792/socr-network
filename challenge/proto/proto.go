package proto

const (
	TypeRQF = 0x00
	TypeRPF = 0x01
	TypeUIF = 0x02

	magicNumber = 20100222
)

type Packet struct {
	Type        uint8
	ID          [64]byte
	Signature   [64]byte
	ListenPort  uint16
	IsDiscovery bool
}
