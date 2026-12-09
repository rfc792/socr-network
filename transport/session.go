package transport

import (
	"bufio"
	"bytes"
	"net"
	"sync"
	"time"
)

type Session struct {
	Conn net.Conn

	ReadMu  sync.Mutex
	WriteMu sync.Mutex

	Reader  *bufio.Reader
	ReadBuf bytes.Buffer

	Created   time.Time
	Connected bool
}

var (
	sessMu   = sync.Mutex{}
	sessions = make(map[[64]byte]*Session)
)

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

func MaintainSessions() {
	for {
		sessMu.Lock()
		for id, sess := range sessions {
			// the session timeout is 10 second!
			if !sess.Connected && time.Since(sess.Created) >= 10*time.Second {
				delete(sessions, id)
			}
		}
		sessMu.Unlock()

		time.Sleep(5 * time.Second)
	}
}
