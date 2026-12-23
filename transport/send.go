package transport

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/rfc792/socr-network/transport/proto"
	"github.com/rfc792/socr-network/utils"
)

const (
	maxDataLength = 1024 * 1024 // 1MB
)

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

func (sess *Session) RestoreSend(data []byte) error {
	sess.SendState.sendMu.Lock()
	defer sess.SendState.sendMu.Unlock()

	return sess.send(data)
}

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

// SDF data 필드에 암호화해서 [id:64][signature:64] 형식으로 전송
// offsets: 0 ~ 64, 64 ~ 128
func (sess *Session) sendRSTRV() error {
	buf := make([]byte, 128)
	copy(buf[0:64], sess.State.ID[:])
	copy(buf[64:128], ed25519.Sign(sess.RestorePrivKey[:], buf[0:64]))

	err := sess.RestoreSend(buf)
	if err != nil {
		return fmt.Errorf("send error: %w", err)
	}

	return nil
}
