package transport

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"socr/transport/proto"
	"time"
)

func (sess *Session) writeAll(data []byte) error {
	sess.WriteMu.Lock()
	defer sess.WriteMu.Unlock()

	for len(data) > 0 {
		n, err := sess.Conn.Write(data)
		if err != nil {
			return fmt.Errorf("write error: %w", err)
		}

		data = data[n:]
	}

	return nil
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
	if !sess.isConnected() {
		return
	}
	defer sess.closeConnection()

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

				buf := make([]byte, 5+binary.BigEndian.Uint32(header[1:]))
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
	if !sess.isConnected() {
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

	if len(data) == 0 {
		return errors.New("invalid data length")
	}

	if !sess.isConnected() {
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

	start := time.Now()

	sess.waitDRCF(sha256.Sum256(data))
	err = sess.writeAll(sdf)
	if err != nil {
		return fmt.Errorf("write sdf packet error: %w", err)
	}

	deadline := start.Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sess.checkDRCFState() {
			return nil
		}

		if !sess.isConnected() {
			return errors.New("closed connection")
		}
	}

	return errors.New("timeout")
}
