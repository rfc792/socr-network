package transport

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"socr/transport/proto"
	"socr/utils"
	"time"
)

const (
	maxDataLength = 1024 * 1024 // 1MB
)

// DRCF은 악성 릴레이가 SDF를 전송하지 않는 상황을 탐지하기 위해 보내는데 통신 장애도 탐지가 가능함.
func (sess *Session) SendDRCF(hash [32]byte) error {
	sess.SendState.cryptoMu.Lock()
	defer sess.SendState.cryptoMu.Unlock()

	var err error
	encrypted := hash[:]
	if !sess.isHandshake() {
		encrypted, err = sess.SendState.SCS.Encrypt(nil, nil, hash[:])
		if err != nil {
			return fmt.Errorf("encrypt error: %w", err)
		}
	}

	pkt := &proto.Packet{
		Type: proto.TypeDRCF,
		Hash: encrypted,
	}

	buf, err := pkt.Build()
	if err != nil {
		return fmt.Errorf("drcf packet build error: %w", err)
	}

	err = utils.WriteAll(sess.Network.Conn, buf)
	if err != nil {
		return fmt.Errorf("write all error: %w", err)
	}

	return nil
}

func (sess *Session) sendSDF(data []byte) error {
	sess.SendState.cryptoMu.Lock()
	defer sess.SendState.cryptoMu.Unlock()

	if len(data) == 0 || len(data) > maxDataLength {
		return errors.New("invalid data length")
	}

	var err error
	encrypted := data
	if !sess.isHandshake() {
		encrypted, err = sess.SendState.SCS.Encrypt(nil, nil, data)
		if err != nil {
			return fmt.Errorf("encrypt error: %w", err)
		}
	}

	pkt := &proto.Packet{
		Type: proto.TypeSDF,
		Data: encrypted,
	}

	sdf, err := pkt.Build()
	if err != nil {
		return fmt.Errorf("packet build error: %w", err)
	}

	err = utils.WriteAll(sess.Network.Conn, sdf)
	if err != nil {
		return fmt.Errorf("write all error: %w", err)
	}

	return nil
}

func (sess *Session) readerClose(conn net.Conn) {
	conn.Close()
	sess.State.Mu.Lock()
	if sess.Network.Conn == conn {
		sess.State.Connected = false
	}

	sess.State.Mu.Unlock()
	sess.Reader.readerMu.Unlock()
}

func (sess *Session) StartReader() {
	if !sess.IsConnected() {
		return
	}

	sess.Reader.readerMu.Lock()
	conn := sess.Network.Conn
	defer sess.readerClose(conn)

	reader := sess.Network.ConnReader
	for {
		t, err := reader.Peek(1)
		if err != nil {
			return
		}

		switch t[0] {
		case proto.TypeSDF:
			{
				// [type:1][data length:4][data:n]
				header, err := reader.Peek(5)
				if err != nil {
					return
				}

				isHandshake := sess.isHandshake()
				length := binary.BigEndian.Uint32(header[1:])
				if isHandshake && length > maxDataLength {
					return
				} else if !isHandshake && length <= 16 {
					return
				} else if !isHandshake && length-16 > maxDataLength {
					return
				}

				buf := make([]byte, 5+length)
				_, err = io.ReadFull(reader, buf)
				if err != nil {
					return
				}

				pkt, err := proto.Parse(buf)
				if err != nil {
					return
				}

				if !isHandshake {
					pkt.Data, err = sess.RCS.Decrypt(nil, nil, pkt.Data)
					if err != nil {
						return
					}

					// rstrv의 경우 waitingRSTRV 상태 변경후 직접 drcf를 보내야함
					if !sess.waitingRSTRV() {
						err = sess.SendDRCF(sha256.Sum256(pkt.Data))
						if err != nil {
							return
						}
					}
				}

				if isHandshake {
					sess.writeBuffer(&sess.Reader.handshakeBuffer, pkt.Data)
				} else if sess.waitingRSTRV() {
					sess.writeBuffer(&sess.Reader.rstrvBuffer, pkt.Data)
				} else {
					sess.writeBuffer(&sess.Reader.buffer, pkt.Data)
				}
			}

		case proto.TypeDRCF:
			{
				buf := make([]byte, 33+16)
				_, err = io.ReadFull(reader, buf)
				if err != nil {
					return
				}

				pkt, err := proto.Parse(buf)
				if err != nil {
					return
				}

				if !sess.isHandshake() {
					pkt.Hash, err = sess.RCS.Decrypt(nil, nil, pkt.Hash)
					if err != nil {
						return
					}
				}

				err = sess.receivedHash([32]byte(pkt.Hash))
				if err != nil {
					return
				}
			}
		case proto.TypeRSTRK:
			{
				if sess.isHandshake() || sess.ReceivedRSTRK() {
					return
				}

				buf := make([]byte, 49)
				_, err = io.ReadFull(reader, buf)
				if err != nil {
					return
				}

				pkt, err := proto.Parse(buf)
				if err != nil {
					return
				}

				rstk, err := sess.RCS.Decrypt(nil, nil, pkt.RestoreKey[:])
				if err != nil {
					return
				}

				copy(sess.RestorePubKey[:], rstk)

				err = sess.SendDRCF(sha256.Sum256(rstk))
				if err != nil {
					return
				}

				sess.State.Mu.Lock()
				sess.State.ReceivedRSTRK = true
				sess.State.Mu.Unlock()
			}
		default:
			{
				return // breaked protocol
			}
		}
	}
}

func (sess *Session) ReadAvailable() int {
	sess.Reader.mu.Lock()
	defer sess.Reader.mu.Unlock()

	return sess.Reader.buffer.Len()
}

func (sess *Session) Read(n int) ([]byte, error) {
	if n < 0 {
		return nil, errors.New("invalid length")
	}

	sess.Reader.mu.Lock()
	defer sess.Reader.mu.Unlock()

	if !sess.IsConnected() && sess.Reader.buffer.Len() <= 0 {
		return nil, errors.New("not connected and no data")
	} else if sess.Reader.buffer.Len() < n {
		return nil, fmt.Errorf("max length is %d", sess.Reader.buffer.Len())
	}

	buf := make([]byte, n)
	sess.Reader.buffer.Read(buf)

	return buf, nil
}

func (sess *Session) HandshakeReadAvailable() int {
	sess.Reader.mu.Lock()
	defer sess.Reader.mu.Unlock()

	return sess.Reader.handshakeBuffer.Len()
}

func (sess *Session) HandshakeRead(n int) ([]byte, error) {
	if n < 0 {
		return nil, errors.New("invalid length")
	}

	sess.Reader.mu.Lock()
	defer sess.Reader.mu.Unlock()

	if !sess.IsConnected() && sess.Reader.handshakeBuffer.Len() <= 0 {
		return nil, errors.New("not connected and no data")
	} else if sess.Reader.handshakeBuffer.Len() < n {
		return nil, fmt.Errorf("max length is %d", sess.Reader.handshakeBuffer.Len())
	}

	buf := make([]byte, n)
	sess.Reader.handshakeBuffer.Read(buf)

	return buf, nil
}

func (sess *Session) RSTRVReadAvailable() int {
	sess.Reader.mu.Lock()
	defer sess.Reader.mu.Unlock()

	return sess.Reader.rstrvBuffer.Len()
}

func (sess *Session) RSTRVRead(n int) ([]byte, error) {
	if n < 0 {
		return nil, errors.New("invalid length")
	}

	sess.Reader.mu.Lock()
	defer sess.Reader.mu.Unlock()

	if !sess.IsConnected() && sess.Reader.rstrvBuffer.Len() <= 0 {
		return nil, errors.New("not connected and no data")
	} else if sess.Reader.rstrvBuffer.Len() < n {
		return nil, fmt.Errorf("max length is %d", sess.Reader.rstrvBuffer.Len())
	}

	buf := make([]byte, n)
	sess.Reader.rstrvBuffer.Read(buf)

	return buf, nil
}

func (sess *Session) send(data []byte) error {
	// sess.SendState.sendMu가 걸려있는지 확인
	if sess.SendState.sendMu.TryLock() {
		sess.SendState.sendMu.Unlock()
		return errors.New("mutex error")
	}

	if !sess.IsConnected() {
		return errors.New("not connected")
	}

	sess.waitDRCF(sha256.Sum256(data))

	err := sess.sendSDF(data)
	if err != nil {
		sess.CloseTransport()
		return fmt.Errorf("send sdf error: %w", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sess.checkDRCF() {
			return nil
		}

		if !sess.IsConnected() {
			return errors.New("closed connection")
		}

		time.Sleep(10 * time.Millisecond)
	}

	sess.CloseTransport()
	return errors.New("timeout")
}

func (sess *Session) Send(data []byte) error {
	// 세션 복구중인지 확인후 복구중이라면 대기
	sess.State.RestoreMu.Lock()
	defer sess.State.RestoreMu.Unlock()

	sess.SendState.sendMu.Lock()
	defer sess.SendState.sendMu.Unlock()

	return sess.send(data)
}

func (sess *Session) HandshakeSend(data []byte) error {
	sess.SendState.sendMu.Lock()
	defer sess.SendState.sendMu.Unlock()

	return sess.send(data)
}
