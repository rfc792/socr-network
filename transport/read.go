package transport

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"github.com/rfc792/socr-network/transport/proto"
	"time"
)

func (sess *Session) readerClose(conn net.Conn) {
	conn.Close()
	sess.State.Mu.Lock()
	if sess.Network.Conn == conn {
		sess.State.Connected = false
		sess.State.Disconnected = time.Now()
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

func (sess *Session) read(buffer *bytes.Buffer, n int) ([]byte, error) {
	if n < 0 {
		return nil, errors.New("invalid length")
	}

	sess.Reader.mu.Lock()
	defer sess.Reader.mu.Unlock()

	if !sess.IsConnected() && buffer.Len() <= 0 {
		return nil, errors.New("not connected and no data")
	} else if buffer.Len() < n {
		return nil, fmt.Errorf("max length is %d", buffer.Len())
	}

	buf := make([]byte, n)
	buffer.Read(buf)

	return buf, nil
}

func (sess *Session) readAvailable(buffer *bytes.Buffer) int {
	sess.Reader.mu.Lock()
	defer sess.Reader.mu.Unlock()
	return buffer.Len()
}

func (sess *Session) ReadAvailable() int {
	return sess.readAvailable(&sess.Reader.buffer)
}

func (sess *Session) HandshakeReadAvailable() int {
	return sess.readAvailable(&sess.Reader.handshakeBuffer)
}

func (sess *Session) RSTRVReadAvailable() int {
	return sess.readAvailable(&sess.Reader.rstrvBuffer)
}

func (sess *Session) Read(n int) ([]byte, error) {
	return sess.read(&sess.Reader.buffer, n)
}

func (sess *Session) HandshakeRead(n int) ([]byte, error) {
	return sess.read(&sess.Reader.handshakeBuffer, n)
}

func (sess *Session) RSTRVRead(n int) ([]byte, error) {
	return sess.read(&sess.Reader.rstrvBuffer, n)
}
