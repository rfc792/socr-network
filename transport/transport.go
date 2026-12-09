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

				sess.addHash(pkt.Hash, time.Now())
			}
		default:
			{
				_, err = sess.Reader.Discard(1)
				if err != nil {
					return
				}
			}
		}
	}
}

func (sess *Session) Raad() ([]byte, error) {
	if !sess.isConnected() {
		return nil, errors.New("not connected")
	}

	return nil, nil
}

func (sess *Session) Send(data []byte) error {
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

	hash := sha256.Sum256(data)
	start := time.Now()

	err = sess.writeAll(sdf)
	if err != nil {
		return fmt.Errorf("write sdf packet error: %w", err)
	}

	deadline := start.Add(5 * time.Second)
	for time.Now().Before(deadline) {
		at, err := sess.popHash(hash)
		if err == nil && !at.Before(start) && !at.After(deadline) {
			return nil
		}

		if !sess.isConnected() {
			return errors.New("closed connection")
		}
	}

	return errors.New("timeout")
}
