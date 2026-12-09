package transport

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"sync"
	"time"
)

type Session struct {
	Created time.Time

	Conn   net.Conn
	Reader *bufio.Reader

	ReadBuf   bytes.Buffer
	ReadBufMu sync.Mutex

	HashesMu sync.Mutex
	Hashes   map[[32]byte]time.Time

	Connected   bool
	ConnectedMu sync.Mutex
}

var (
	sessMu   = sync.Mutex{}
	sessions = make(map[[64]byte]*Session)
)

func (sess *Session) isConnected() bool {
	sess.ConnectedMu.Lock()
	defer sess.ConnectedMu.Unlock()

	return sess.Connected
}

func (sess *Session) closeConnection() {
	sess.ConnectedMu.Lock()
	defer sess.ConnectedMu.Unlock()
	sess.Connected = false
}

func (sess *Session) writeReadBuf(data []byte) {
	sess.ReadBufMu.Lock()
	defer sess.ReadBufMu.Unlock()

	sess.ReadBuf.Write(data)
}

func (sess *Session) addHash(hash [32]byte, received time.Time) {
	sess.HashesMu.Lock()
	defer sess.HashesMu.Unlock()

	sess.Hashes[hash] = received
}

func (sess *Session) popHash(hash [32]byte) (time.Time, error) {
	sess.HashesMu.Lock()
	defer sess.HashesMu.Unlock()

	at, ok := sess.Hashes[hash]
	if !ok {
		return time.Time{}, errors.New("not found")
	}

	delete(sess.Hashes, hash)

	return at, nil
}

func NewSession(id [64]byte) bool {
	sessMu.Lock()
	defer sessMu.Unlock()

	if sessions[id] == nil {
		sessions[id] = &Session{
			Created:   time.Now(),
			Connected: false,
			Hashes:    make(map[[32]byte]time.Time),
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
			// the session timeout is 10 second!
			if !sess.isConnected() && time.Since(sess.Created) >= 10*time.Second {
				delete(sessions, id)
			}
		}
		sessMu.Unlock()

		time.Sleep(5 * time.Second)
	}
}
