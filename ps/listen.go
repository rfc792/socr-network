package ps

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"socr/challenge"
	"socr/transport"
	"socr/transport/proto"
	"time"

	"github.com/flynn/noise"
)

type HandlerFunc func(sess *transport.Session)
type Config struct {
	ListenPort     uint16
	SessionHandler HandlerFunc
	XPubKey        []byte
	XPrivKey       []byte
	EPrivKey       ed25519.PrivateKey
}

func (cfg *Config) handshake(sess *transport.Session) error {
	n := 0
	start := time.Now()
	for time.Now().Before(start.Add(5 * time.Second)) {
		n = sess.ReadAvailable()
		if n == 0 {
			time.Sleep(10 * time.Millisecond)
			continue
		}

		break
	}

	if n == 0 {
		return errors.New("timeout")
	}

	data, err := sess.Read(n)
	if err != nil {
		return fmt.Errorf("read error: %w", err)
	}

	server, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: noise.NewCipherSuite(
			noise.DH25519,
			noise.CipherChaChaPoly,
			noise.HashSHA256,
		),
		Pattern:   noise.HandshakeNK,
		Initiator: false,
		StaticKeypair: noise.DHKey{
			Private: cfg.XPrivKey,
			Public:  cfg.XPubKey,
		},
	})
	if err != nil {
		return fmt.Errorf("new handshake state error: %w", err)
	}

	_, _, _, err = server.ReadMessage(nil, data)
	if err != nil {
		return fmt.Errorf("read handshake message error: %w", err)
	}

	err = sess.SendDRCF(sha256.Sum256(data))
	if err != nil {
		return fmt.Errorf("send drcf error: %w", err)
	}

	data2, rcs, scs, err := server.WriteMessage(nil, nil)
	if err != nil {
		return fmt.Errorf("make handshake error: %w", err)
	}

	sess.RCS = rcs
	sess.SendState.SCS = scs

	err = sess.Send(data2)
	if err != nil {
		return fmt.Errorf("send handshake error: %w", err)
	}

	return nil
}

func (cfg *Config) handler(sess *transport.Session) {
	go sess.StartReader()
	err := cfg.handshake(sess)
	if err != nil {
		//fmt.Printf("(-) handshake error: %s\n", err.Error())
		sess.Close()
		return
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sess.ReceivedRSTRK() {
			go cfg.SessionHandler(sess)
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	sess.Close()
}

func (cfg *Config) newConnection(conn net.Conn) {
	buf := make([]byte, 65)
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, err := io.ReadFull(conn, buf)
	if err != nil {
		conn.Close()
		return
	}
	conn.SetDeadline(time.Time{})

	pkt, err := proto.Parse(buf)
	if err != nil {
		conn.Close()
		return
	}

	if pkt.Type != proto.TypeIF {
		conn.Close()
		return
	}

	sess := transport.FindSession(pkt.ID)
	if sess == nil {
		conn.Close()
		return
	}

	sess.State.Mu.Lock()
	if sess.State.Connected || sess.Conn != nil {
		conn.Close()
		sess.State.Mu.Unlock()
		return
	} else if !sess.State.Connected && time.Since(sess.State.Created) >= 10*time.Second {
		conn.Close()
		sess.State.Mu.Unlock()
		return
	}

	sess.Conn = conn
	sess.ConnReader = bufio.NewReader(conn)
	sess.State.Connected = true
	sess.State.Handshake = true
	sess.State.ReceivedRSTRK = false
	sess.State.Mu.Unlock()

	cfg.handler(sess)
}

func (cfg *Config) listen() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", cfg.ListenPort))
	if err != nil {
		return fmt.Errorf("listen error: %w", err)
	}
	defer ln.Close()

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}

		go cfg.newConnection(conn)
	}
}

func (cfg *Config) Start() error {
	go transport.MaintainSessions()
	go challenge.Listen(cfg.ListenPort, cfg.EPrivKey)
	return cfg.listen()
}
