package transport

import (
	"bufio"
	"crypto/ed25519"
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

	if !ed25519.Verify(sess.RestorePubKey[:], pkt.ID[:], pkt.Signature[:]) {
		return nil, fmt.Errorf("invalid signature")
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
		Type: proto.TypeRSTRQ,
		ID:   sess.State.ID,
	}

	copy(pkt.Signature[:], ed25519.Sign(sess.RestorePrivKey[:], pkt.ID[:]))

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
