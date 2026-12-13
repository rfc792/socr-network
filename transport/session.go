package transport

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/flynn/noise"
)

type DRCFState struct {
	Mu       sync.Mutex
	Waiting  bool
	Received bool
	DataHash [32]byte // expect hash
}

type Session struct {
	Created time.Time

	Conn   net.Conn
	Reader *bufio.Reader

	DRCF DRCFState

	sendMu  sync.Mutex
	writeMu sync.Mutex

	readBuf   bytes.Buffer
	readBufMu sync.Mutex

	Connected   bool
	ConnectedMu sync.Mutex

	Handshake   bool
	HandshakeMu sync.Mutex

	SCS *noise.CipherState // send
	RCS *noise.CipherState // read
}

var (
	sessMu   = sync.Mutex{}
	sessions = make(map[[64]byte]*Session)
)

func (sess *Session) IsConnected() bool {
	sess.ConnectedMu.Lock()
	defer sess.ConnectedMu.Unlock()

	return sess.Connected
}

// close connection
func (sess *Session) Close() {
	sess.ConnectedMu.Lock()
	defer sess.ConnectedMu.Unlock()

	sess.Connected = false
	sess.Conn.Close()
}

func (sess *Session) writeReadBuf(data []byte) {
	sess.readBufMu.Lock()
	defer sess.readBufMu.Unlock()

	sess.readBuf.Write(data)
}

func (sess *Session) waitDRCF(hash [32]byte) {
	sess.DRCF.Mu.Lock()
	defer sess.DRCF.Mu.Unlock()

	sess.DRCF.Waiting = true
	sess.DRCF.DataHash = hash
	sess.DRCF.Received = false
}

func (sess *Session) checkDRCFState() bool {
	sess.DRCF.Mu.Lock()
	defer sess.DRCF.Mu.Unlock()

	return sess.DRCF.Received
}

func (sess *Session) receivedHash(hash [32]byte) error {
	sess.DRCF.Mu.Lock()
	defer sess.DRCF.Mu.Unlock()

	if !sess.DRCF.Waiting {
		return errors.New("breaked protocol")
	}

	if hash != sess.DRCF.DataHash {
		return errors.New("hash is not correct")
	}

	sess.HandshakeMu.Lock()
	if sess.Handshake && sess.SCS != nil {
		sess.Handshake = false
	}
	sess.HandshakeMu.Unlock()

	sess.DRCF.Waiting = false
	sess.DRCF.Received = true

	return nil
}

func (sess *Session) isHandshake() bool {
	sess.HandshakeMu.Lock()
	defer sess.HandshakeMu.Unlock()

	return sess.Handshake
}

func NewSession(id [64]byte) bool {
	sessMu.Lock()
	defer sessMu.Unlock()

	if sessions[id] == nil {
		sessions[id] = &Session{
			Created:   time.Now(),
			Connected: false,
		}

		return true
	}

	return false
}

func FindSession(id [64]byte) *Session {
	sessMu.Lock()
	defer sessMu.Unlock()

	return sessions[id]
}

func MaintainSessions() {
	for {
		sessMu.Lock()
		for id, sess := range sessions {
			sess.ConnectedMu.Lock()
			// the session timeout is 10 second!
			if !sess.Connected && time.Since(sess.Created) >= 10*time.Second {
				delete(sessions, id)
			}
			sess.ConnectedMu.Unlock()
		}
		sessMu.Unlock()

		time.Sleep(5 * time.Second)
	}
}
