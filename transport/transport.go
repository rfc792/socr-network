// TODO: 단일 고루틴으로 들어오는 패킷 전부 읽어서 처리하는거로 변경해야함. SDF면 받아서 ReadBuffer에 추가하고, DRCF면 hash 값만 파싱해서 map에 저장해두는걸로.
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

func (sess *Session) readPacket(protoType uint8, timeout time.Duration) (*proto.Packet, error) {
	sess.ReadMu.Lock()
	defer sess.ReadMu.Unlock()

	start := time.Now()
	sess.Conn.SetDeadline(start.Add(timeout))
	defer sess.Conn.SetDeadline(time.Time{})

	for time.Now().Before(start.Add(timeout)) {
		t, err := sess.Reader.Peek(1)
		if err != nil {
			return nil, fmt.Errorf("reader error: %w", err)
		}

		switch t[0] {
		case proto.TypeSDF:
			{
				// [type:1][data length:4][data:n]
				header, err := sess.Reader.Peek(5)
				if err != nil {
					return nil, fmt.Errorf("sdf header read error: %w", err)
				}

				buf := make([]byte, 5+binary.BigEndian.Uint32(header[1:]))
				_, err = io.ReadFull(sess.Reader, buf)
				if err != nil {
					return nil, fmt.Errorf("sdf raed full error: %w", err)
				}

				pkt, err := proto.Parse(buf)
				if err != nil {
					return nil, fmt.Errorf("sdf parse error: %w", err)
				}

				err = sess.sendDRCF(sha256.Sum256(pkt.Data))
				if err != nil {
					return nil, fmt.Errorf("send drcf error: %w", err)
				}

				if protoType == proto.TypeSDF {
					return pkt, nil
				}

				sess.ReadBuf.Write(pkt.Data)
				continue
			}

		case proto.TypeDRCF:
			{
				if proto.TypeDRCF == protoType {
					buf := make([]byte, 33)
					_, err = io.ReadFull(sess.Reader, buf)
					if err != nil {
						return nil, fmt.Errorf("drcf read full error: %w", err)
					}

					pkt, err := proto.Parse(buf)
					if err != nil {
						return nil, fmt.Errorf("parse drcf error: %w", err)
					}

					return pkt, nil
				}

				_, err = sess.Reader.Discard(33)
				if err != nil {
					return nil, fmt.Errorf("discard error: %w", err)
				}
			}

		default:
			{
				_, err = sess.Reader.Discard(1)
				if err != nil {
					return nil, fmt.Errorf("discard error: %w", err)
				}
			}
		}
	}

	return nil, fmt.Errorf("timeout")
}

func (sess *Session) Raad() ([]byte, error) {
	if !sess.Connected {
		return nil, errors.New("not connected")
	}

	return nil, nil
}

func (sess *Session) Send(data []byte) error {
	if !sess.Connected {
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

	err = sess.writeAll(sdf)
	if err != nil {
		return fmt.Errorf("write sdf packet error: %w", err)
	}

	rpkt, err := sess.readPacket(proto.TypeDRCF, 5*time.Second)
	if err != nil {
		return fmt.Errorf("read packet error: %w", err)
	}

	if rpkt.Hash != sha256.Sum256(data) {
		return fmt.Errorf("hash is diffrent")
	}

	return nil
}
