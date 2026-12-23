package ps

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/rfc792/socr-network/challenge"
	"github.com/rfc792/socr-network/transport"
	"github.com/rfc792/socr-network/transport/proto"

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

	data, err := sess.HandshakeRead(n)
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

	err = sess.RestoreSend(data2)
	if err != nil {
		return fmt.Errorf("send handshake error: %w", err)
	}

	return nil
}

func handleRSTRV(sess *transport.Session) error {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		n := sess.RSTRVReadAvailable()
		if n != 128 {
			time.Sleep(10 * time.Millisecond)
			continue
		}

		buf, err := sess.RSTRVRead(n)
		if err != nil {
			return fmt.Errorf("raed error: %w", err)
		}

		// offsets: 0 ~ 64, 64 ~ 128
		if !ed25519.Verify(sess.RestorePubKey[:], buf[0:64], buf[64:128]) {
			return fmt.Errorf("invalid signature")
		}

		sess.State.Mu.Lock()
		sess.State.WaitingRSTRV = false
		sess.State.Mu.Unlock()

		err = sess.SendDRCF(sha256.Sum256(buf))
		if err != nil {
			return fmt.Errorf("send drcf error: %w", err)
		}

		return nil
	}

	return errors.New("timeout")
}

func (cfg *Config) handler(sess *transport.Session, restore bool) {
	go sess.StartReader()
	err := cfg.handshake(sess)
	if err != nil {
		//fmt.Printf("(-) handshake error: %s\n", err.Error())
		sess.CloseTransport()
		return
	}

	if restore {
		err = handleRSTRV(sess)
		if err != nil {
			sess.CloseTransport()
			return
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sess.ReceivedRSTRK() {
			sess.State.Mu.Lock()
			defer sess.State.Mu.Unlock()
			if sess.State.Handler {
				return
			}

			sess.State.Handler = true
			go cfg.SessionHandler(sess)

			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	sess.CloseTransport()
}

func (cfg *Config) newConnection(conn net.Conn) {
	reader := bufio.NewReader(conn)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	t, err := reader.Peek(1)
	if err != nil {
		conn.Close()
		return
	}

	if t[0] == proto.TypeRSTRQ {
		buf := make([]byte, 137)
		_, err = io.ReadFull(reader, buf)
		if err != nil {
			conn.Close()
			return
		}
		conn.SetReadDeadline(time.Time{})

		pkt, err := proto.Parse(buf)
		if err != nil {
			conn.Close()
			return
		}

		sess, err := transport.RestoreSession(conn, reader, pkt)
		if err != nil {
			conn.Close()
			return
		}

		cfg.handler(sess, true)
		sess.State.RestoreMu.Unlock()
		return
	} else if t[0] != proto.TypeIF {
		conn.Close()
		return
	}

	buf := make([]byte, 65)
	_, err = io.ReadFull(reader, buf)
	if err != nil {
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})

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
	if sess.State.Connected || sess.Network.Conn != nil {
		conn.Close()
		sess.State.Mu.Unlock()
		return
	} else if !sess.State.Connected && time.Since(sess.State.Created) >= 10*time.Second {
		conn.Close()
		sess.State.Mu.Unlock()
		return
	}

	sess.Network.Conn = conn
	sess.Network.ConnReader = reader
	sess.State.Connected = true
	sess.State.Handshake = true
	sess.State.ReceivedRSTRK = false
	sess.State.Mu.Unlock()

	cfg.handler(sess, false)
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
