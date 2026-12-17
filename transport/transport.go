package transport

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"socr/transport/proto"
	"socr/utils"
	"time"
)

const (
	maxDataLength = 1024 * 1024 // 1MB
)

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

	err = utils.WriteAll(sess.Conn, buf)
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

	err = utils.WriteAll(sess.Conn, sdf)
	if err != nil {
		return fmt.Errorf("write all error: %w", err)
	}

	return nil
}

func (sess *Session) StartReader() {
	if !sess.IsConnected() {
		return
	}
	defer sess.Close()

	for {
		t, err := sess.ConnReader.Peek(1)
		if err != nil {
			return
		}

		switch t[0] {
		case proto.TypeSDF:
			{
				// [type:1][data length:4][data:n]
				header, err := sess.ConnReader.Peek(5)
				if err != nil {
					return
				}

				length := binary.BigEndian.Uint32(header[1:])
				if length > maxDataLength {
					return
				}

				buf := make([]byte, 5+length)
				_, err = io.ReadFull(sess.ConnReader, buf)
				if err != nil {
					return
				}

				pkt, err := proto.Parse(buf)
				if err != nil {
					return
				}

				if !sess.isHandshake() {
					pkt.Data, err = sess.RCS.Decrypt(nil, nil, pkt.Data)
					if err != nil {
						return
					}

					err = sess.SendDRCF(sha256.Sum256(pkt.Data))
					if err != nil {
						return
					}
				}

				sess.writeReadBuf(pkt.Data)
			}

		case proto.TypeDRCF:
			{
				buf := make([]byte, 33+16)
				_, err = io.ReadFull(sess.ConnReader, buf)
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
				_, err = io.ReadFull(sess.ConnReader, buf)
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

func (sess *Session) Send(data []byte) error {
	sess.SendState.sendMu.Lock()
	defer sess.SendState.sendMu.Unlock()

	if !sess.IsConnected() {
		return errors.New("not connected")
	}

	sess.waitDRCF(sha256.Sum256(data))

	err := sess.sendSDF(data)
	if err != nil {
		sess.Close()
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

	sess.Close()
	return errors.New("timeout")
}
