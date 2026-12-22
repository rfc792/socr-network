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

type State struct {
	Mu        sync.Mutex // State 구조체 필드를 보호
	RestoreMu sync.Mutex // 복구중에 Send를 사용하지 못하도록 보호

	ID           [64]byte
	Created      time.Time
	Disconnected time.Time
	LastRSTRK    time.Time // 마지막으로 받은 RSTRK 패킷의 timestamp

	Connected     bool // 현재 transport가 정상 연결 되었는지
	Handler       bool // session handler가 정상 실행중인지
	Handshake     bool
	ReceivedRSTRK bool
	WaitingRSTRV  bool

	DRCF DRCFState
}

type DRCFState struct {
	Waiting  bool     // DRCF를 대기중인지 나타내는 필드
	Received bool     // 예상한 해시 값을 받았는지 나타내는 필드
	DataHash [32]byte // 예상한 SHA-256 해시 값
}

type SendState struct {
	sendMu   sync.Mutex // SDF 패킷의 송신과 DRCF 패킷의 수신 동시 수행 보호
	cryptoMu sync.Mutex // 암호화 상태와 동시 쓰기 보호

	SCS *noise.CipherState
}

type Reader struct {
	mu       sync.Mutex // 버퍼의 동시 읽기 및 쓰기를 보호
	readerMu sync.Mutex // Reader가 동시에 실행되는것을 방지

	buffer          bytes.Buffer // 수신한 SDF 패킷의 데이터를 스트림으로 저장하는 버퍼
	handshakeBuffer bytes.Buffer // nosise protocol handshake 과정에서 사용되는 패킷을 저장하는 버퍼
	rstrvBuffer     bytes.Buffer // rstrv 패킷을 저장하는 버퍼
}

type Network struct {
	Conn       net.Conn
	ConnReader *bufio.Reader
}

type Session struct {
	State     State
	Reader    Reader
	Network   Network
	SendState SendState

	RestorePubKey  [32]byte
	RestorePrivKey [64]byte

	RCS *noise.CipherState // read
}

var (
	sessMu   = sync.Mutex{}
	sessions = make(map[[64]byte]*Session)
)

func (sess *Session) waitingRSTRV() bool {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	return sess.State.WaitingRSTRV
}

func (sess *Session) ReceivedRSTRK() bool {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	return sess.State.ReceivedRSTRK
}

func (sess *Session) writeBuffer(buffer *bytes.Buffer, data []byte) {
	sess.Reader.mu.Lock()
	defer sess.Reader.mu.Unlock()
	buffer.Write(data)
}

func (sess *Session) IsConnected() bool {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	return sess.State.Connected
}

func (sess *Session) isHandshake() bool {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	return sess.State.Handshake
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

// 핸들러가 종료 될때 쓰는 함수
func (sess *Session) Close() {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()

	sess.State.Handler = false
	sess.State.Connected = false
	sess.State.Disconnected = time.Now()
	sess.Network.Conn.Close()
}

// 핸들러 종료 없이 세션을 종료 시킬때 사용되는 함수
func (sess *Session) CloseTransport() {
	sess.State.Mu.Lock()
	defer sess.State.Mu.Unlock()
	sess.State.Connected = false
	sess.State.Disconnected = time.Now()
	sess.Network.Conn.Close()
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

func NewSession(id [64]byte, discovery bool) bool {
	sessMu.Lock()
	defer sessMu.Unlock()

	if sessions[id] == nil {
		if discovery {
			return true
		}

		sessions[id] = &Session{
			State: State{
				ID:        id,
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
			if !sess.State.Connected {
				if sess.State.Disconnected.IsZero() {
					// 생성된 뒤 한 번도 연결되지 않은 세션
					if time.Now().After(sess.State.Created.Add(5 * time.Second)) {
						delete(sessions, id)
					}
				} else {
					// 세션의 연결이 끊어진지 5초가 지난 경우
					if time.Now().After(sess.State.Disconnected.Add(5 * time.Second)) {
						delete(sessions, id)
					}
				}

			}
			sess.State.Mu.Unlock()
		}
		sessMu.Unlock()

		time.Sleep(5 * time.Second)
	}
}
