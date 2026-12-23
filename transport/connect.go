package transport

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/rfc792/socr-network/transport/proto"
	"github.com/rfc792/socr-network/utils"

	"github.com/flynn/noise"
)

type Config struct {
	Addr   string
	Port   uint16
	ID     [64]byte
	PubKey []byte
}

func (cfg *Config) handshake(sess *Session) error {
	sess.SendState.sendMu.Lock()
	defer sess.SendState.sendMu.Unlock()

	client, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: noise.NewCipherSuite(
			noise.DH25519,
			noise.CipherChaChaPoly,
			noise.HashSHA256,
		),
		Pattern:    noise.HandshakeNK,
		Initiator:  true,
		PeerStatic: cfg.PubKey,
	})
	if err != nil {
		return fmt.Errorf("new handshake state error: %w", err)
	}

	data, _, _, err := client.WriteMessage(nil, nil)
	if err != nil {
		return fmt.Errorf("make handshake error: %w", err)
	}

	err = sess.send(data)
	if err != nil {
		return fmt.Errorf("send handshake error: %w", err)
	}

	n := 0
	start := time.Now()
	for time.Now().Before(start.Add(5 * time.Second)) {
		n = sess.HandshakeReadAvailable()
		if n == 0 {
			time.Sleep(10 * time.Millisecond)
			continue
		}

		break
	}

	if n == 0 {
		return errors.New("timeout")
	}

	data2, err := sess.HandshakeRead(n)
	if err != nil {
		return fmt.Errorf("read error: %w", err)
	}

	_, sess.SendState.SCS, sess.RCS, err = client.ReadMessage(nil, data2)
	if err != nil {
		return fmt.Errorf("read handshake error: %w", err)
	}

	err = sess.SendDRCF(sha256.Sum256(data2))
	if err != nil {
		return fmt.Errorf("send drcf error: %w", err)
	}

	sess.State.Mu.Lock()
	sess.State.Handshake = false
	sess.State.Mu.Unlock()

	return nil
}

// 세션 복구용 RSTRK 패킷을 전송후 DRCF 패킷을 받는 함수!
func (sess *Session) doRSTRK() error {
	sess.SendState.cryptoMu.Lock()
	defer sess.SendState.cryptoMu.Unlock()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("ed25519 generate key error: %w", err)
	}

	copy(sess.RestorePubKey[:], pub)
	copy(sess.RestorePrivKey[:], priv)

	encrypted, err := sess.SendState.SCS.Encrypt(nil, nil, sess.RestorePubKey[:])
	if err != nil {
		return fmt.Errorf("encrypt error: %w", err)
	}

	pkt := &proto.Packet{
		Type: proto.TypeRSTRK,
	}
	copy(pkt.RestoreKey[:], encrypted)

	buf, err := pkt.Build()
	if err != nil {
		return fmt.Errorf("build packet error: %w", err)
	}

	sess.waitDRCF(sha256.Sum256(sess.RestorePubKey[:]))
	err = utils.WriteAll(sess.Network.Conn, buf)
	if err != nil {
		return fmt.Errorf("write error: %w", err)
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

	return fmt.Errorf("drcf timeout")
}

func (cfg *Config) Connect() (*Session, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", cfg.Addr, cfg.Port), 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial error: %w", err)
	}

	pkt := &proto.Packet{
		Type: proto.TypeIF,
		ID:   cfg.ID,
	}

	buf, err := pkt.Build()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("packet build error: %w", err)
	}

	err = utils.WriteAll(conn, buf)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("if packet write error: %w", err)
	}

	sess := &Session{
		Network: Network{
			Conn:       conn,
			ConnReader: bufio.NewReader(conn),
		},
		State: State{
			ID:        cfg.ID,
			Connected: true,
			Handshake: true,
		},
	}

	go sess.StartReader()
	err = cfg.handshake(sess)
	if err != nil {
		//fmt.Printf("(-) handshake error: %s\n", err.Error())
		sess.CloseTransport()
		return nil, fmt.Errorf("handshake error: %w", err)
	}

	err = sess.doRSTRK()
	if err != nil {
		sess.CloseTransport()
		return nil, fmt.Errorf("do rstrk error: %w", err)
	}

	return sess, nil
}
