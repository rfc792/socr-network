package transport

import (
	"bufio"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"socr/transport/proto"
	"socr/utils"
	"time"
)

func RestoreSession(conn net.Conn, reader *bufio.Reader, pkt *proto.Packet) (*Session, error) {
	sessMu.Lock()
	defer sessMu.Unlock()

	if pkt.Type != proto.TypeRSTRQ {
		return nil, fmt.Errorf("invalid packet type: %d", pkt.Type)
	}

	sess, ok := sessions[pkt.ID]
	if !ok {
		return nil, errors.New("not found")
	}

	// [id:64][timestamp:64]
	buf := make([]byte, 128)
	copy(buf[:64], pkt.ID[:])
	binary.BigEndian.PutUint64(buf[64:128], pkt.TimeStamp)

	if !ed25519.Verify(sess.RestorePubKey[:], buf, pkt.Signature[:]) {
		return nil, fmt.Errorf("invalid signature")
	}

	// timestamp를 확인
	diff := time.Since(time.Unix(int64(pkt.TimeStamp), 0).UTC())
	if diff > 5*time.Second || diff < -5*time.Second {
		return nil, fmt.Errorf("invalid timestamp: %d", pkt.TimeStamp)
	}

	sess.State.RestoreMu.Lock()
	sess.CloseTransport()

	// 이전 Reader가 sess.CloseTransport()로 종료 되었는지 검증
	sess.Reader.readerMu.Lock()
	defer sess.Reader.readerMu.Unlock()

	sess.Network.Conn = conn
	sess.Network.ConnReader = reader

	sess.Reader.mu.Lock()
	sess.Reader.handshakeBuffer.Reset()
	sess.Reader.mu.Unlock()

	sess.RCS = nil
	sess.SendState.SCS = nil

	sess.State.Mu.Lock()
	sess.State.Connected = true
	sess.State.Handshake = true
	sess.State.ReceivedRSTRK = true
	sess.State.DRCF = DRCFState{}
	sess.State.Mu.Unlock()

	return sess, nil
}

func (sess *Session) ChangeS(cfg *Config, addr string, port uint16) error {
	sess.State.RestoreMu.Lock()
	defer sess.State.RestoreMu.Unlock()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", addr, port), 5*time.Second)
	if err != nil {
		return fmt.Errorf("dial error: %w", err)
	}

	// rstrq 패킷을 구성하고 전송
	pkt := &proto.Packet{
		Type:      proto.TypeRSTRQ,
		ID:        sess.State.ID,
		TimeStamp: uint64(time.Now().UTC().Unix()),
	}

	// [id:64][timestamp:64]
	buf := make([]byte, 128)
	copy(buf[:64], pkt.ID[:])
	binary.BigEndian.PutUint64(buf[64:128], pkt.TimeStamp)
	copy(pkt.Signature[:], ed25519.Sign(sess.RestorePrivKey[:], buf))

	rstrq, err := pkt.Build()
	if err != nil {
		conn.Close()
		return fmt.Errorf("packet build error: %w", err)
	}

	err = utils.WriteAll(conn, rstrq)
	if err != nil {
		conn.Close()
		return fmt.Errorf("write all error: %w", err)
	}

	// 기존 연결 종료
	sess.CloseTransport()

	// 이전 Reader가 sess.CloseTransport()로 종료 되었는지 검증
	sess.Reader.readerMu.Lock()

	// 상태 초기화
	sess.Network.Conn = conn
	sess.Network.ConnReader = bufio.NewReader(conn)

	sess.Reader.mu.Lock()
	sess.Reader.handshakeBuffer.Reset()
	sess.Reader.mu.Unlock()

	sess.RCS = nil
	sess.SendState.SCS = nil

	sess.State.Mu.Lock()
	sess.State.DRCF = DRCFState{}
	sess.State.Handshake = true
	sess.State.Connected = true
	sess.State.Mu.Unlock()

	sess.Reader.readerMu.Unlock()
	go sess.StartReader()

	err = cfg.handshake(sess)
	if err != nil {
		sess.CloseTransport()
		return fmt.Errorf("handshake error: %w", err)
	}

	return nil
}
