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

func (sess *Session) writeAll(data []byte) error {
	sess.WriteMu.Lock()
	defer sess.WriteMu.Unlock()

	return utils.WriteAll(sess.Conn, data)
}

func (sess *Session) sendDRCF(hash [32]byte) error {
	pkt := &proto.Packet{
		Type: proto.TypeDRCF,
		Hash: hash,
	}

	buf, err := pkt.Build()
	if err != nil {
		return fmt.Errorf("drcf packet build error: %w", err)
	}

	err = sess.writeAll(buf)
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
		t, err := sess.Reader.Peek(1)
		if err != nil {
			return
		}

		switch t[0] {
		case proto.TypeSDF:
			{
				// [type:1][data length:4][data:n]
				header, err := sess.Reader.Peek(5)
				if err != nil {
					return
				}

				length := binary.BigEndian.Uint32(header[1:])
				if length > maxDataLength {
					return
				}

				buf := make([]byte, 5+length)
				_, err = io.ReadFull(sess.Reader, buf)
				if err != nil {
					return
				}

				pkt, err := proto.Parse(buf)
				if err != nil {
					return
				}

				err = sess.sendDRCF(sha256.Sum256(pkt.Data))
				if err != nil {
					return
				}

				sess.writeReadBuf(pkt.Data)
			}

		case proto.TypeDRCF:
			{
				buf := make([]byte, 33)
				_, err = io.ReadFull(sess.Reader, buf)
				if err != nil {
					return
				}

				pkt, err := proto.Parse(buf)
				if err != nil {
					return
				}

				err = sess.receivedHash(pkt.Hash)
				if err != nil {
					return
				}
			}
		default:
			{
				return // breaked protocol
			}
		}
	}
}

func (sess *Session) ReadAvailable() int {
	sess.ReadBufMu.Lock()
	defer sess.ReadBufMu.Unlock()

	return sess.ReadBuf.Len()
}

func (sess *Session) Read(n int) ([]byte, error) {
	if !sess.IsConnected() {
		return nil, errors.New("not connected")
	}

	if n < 0 {
		return nil, errors.New("invalid length")
	}

	sess.ReadBufMu.Lock()
	defer sess.ReadBufMu.Unlock()

	if sess.ReadBuf.Len() < n {
		return nil, fmt.Errorf("max length is %d", sess.ReadBuf.Len())
	}

	buf := make([]byte, n)
	sess.ReadBuf.Read(buf)

	return buf, nil
}

func (sess *Session) Send(data []byte) error {
	sess.SendMu.Lock()
	defer sess.SendMu.Unlock()

	if len(data) == 0 || len(data) > maxDataLength {
		return errors.New("invalid data length")
	}

	if !sess.IsConnected() {
		return errors.New("not connected")
	}

	pkt := &proto.Packet{
		Type: proto.TypeSDF,
		Data: data,
	}

	sdf, err := pkt.Build()
	if err != nil {
		return fmt.Errorf("packet build error: %w", err)
	}

	sess.waitDRCF(sha256.Sum256(data))
	err = sess.writeAll(sdf)
	if err != nil {
		sess.Close()
		return fmt.Errorf("write sdf packet error: %w", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sess.checkDRCFState() {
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
