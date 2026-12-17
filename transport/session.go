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
	Waiting  bool     // DRCF를 대기중인지 나타내는 필드
	Received bool     // 예상한 해시 값을 받았는지 나타내는 필드
	DataHash [32]byte // 예상한 SHA-256 해시 값
}

type State struct {
	Mu sync.Mutex // State 구조체 필드를 보호

	Created time.Time

	Connected     bool
	Handshake     bool
	ReceivedRSTRK bool

	DRCF DRCFState
}

type SendState struct {
	sendMu   sync.Mutex // SDF 패킷의 송신과 DRCF 패킷의 수신 동시 수행 보호
	cryptoMu sync.Mutex // 암호화 상태와 동시 쓰기 보호
	SCS      *noise.CipherState
}

type Reader struct {
	mu     sync.Mutex   // 버퍼의 동시 읽기 및 쓰기를 보호
	buffer bytes.Buffer // 수신한 SDF 패킷의 데이터를 스트림으로 저장하는 버퍼
}

type Session struct {
	Conn       net.Conn
	ConnReader *bufio.Reader

	State     State
	Reader    Reader
	SendState SendState

	RestorePubKey  [32]byte
	RestorePrivKey [64]byte

	RCS *noise.CipherState // read
}

var (
	sessMu   = sync.Mutex{}
	sessions = make(map[[64]byte]*Session)
)

func (sess *Session) ReceivedRSTRK() bool {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	return sess.State.ReceivedRSTRK
}

func (sess *Session) IsConnected() bool {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	return sess.State.Connected
}

// close connection
func (sess *Session) Close() {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	sess.State.Connected = false
	sess.Conn.Close()
}

func (sess *Session) writeReadBuf(data []byte) {
	sess.Reader.mu.Lock()
	defer sess.Reader.mu.Unlock()

	sess.Reader.buffer.Write(data)
}

func (sess *Session) checkDRCF() bool {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	return sess.State.DRCF.Received
}

func (sess *Session) waitDRCF(hash [32]byte) {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	sess.State.DRCF.Waiting = true
	sess.State.DRCF.DataHash = hash
	sess.State.DRCF.Received = false
}

func (sess *Session) receivedHash(hash [32]byte) error {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	// DRCF 대기 상태가 아닌데, DRCF 패킷이 온 경우는 프로토콜 위반
	if !sess.State.DRCF.Waiting {
		return errors.New("breaked protocol")
	}

	if hash != sess.State.DRCF.DataHash {
		return errors.New("hash is not correct")
	}

	// handshake의 상태가 true이지만 키 교환이 성립되어 SCS가 nil이 아닌 경우 상태를 변경
	if sess.State.Handshake && sess.SendState.SCS != nil {
		sess.State.Handshake = false
	}

	sess.State.DRCF.Waiting = false
	sess.State.DRCF.Received = true

	return nil
}

func (sess *Session) isHandshake() bool {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	return sess.State.Handshake
}

func NewSession(id [64]byte) bool {
	sessMu.Lock()
	defer sessMu.Unlock()

	if sessions[id] == nil {
		sessions[id] = &Session{
			State: State{
				Created:   time.Now(),
				Connected: false,
			},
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
			sess.State.Mu.Lock()
			// the session timeout is 10 second!
			if !sess.State.Connected && time.Since(sess.State.Created) >= 10*time.Second {
				delete(sessions, id)
			}
			sess.State.Mu.Unlock()
		}
		sessMu.Unlock()

		time.Sleep(5 * time.Second)
	}
}
