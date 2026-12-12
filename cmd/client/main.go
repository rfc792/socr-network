/*
socr-network 구조 설명!!

PS: 클라이언트들이 보유하고 있는 공개키에 대응하는 개인키를 보유하고 특정 IPv4나 도메인에 종속되지 않는 주체 입니다.
CR: 자신이 접속한 S와 다른 클라이언트들 사이에서 UDP/TCP 중계 역할을 수행하는 클라이언트 입니다.
S: PS일수도 있고 CR일수도 있는 주체 입니다.
C: S에 연결하는 주체 입니다.

동작
1. 클라이언트들은 외부 의존성 없이, S가 존재할 가능성이 높은 CIDR 대역이나 무작위 IPv4 주소를 스캔하고 챌린지 요청을 보내어 서버를 자율적으로 탐색합니다.
2. PS와 CR은 프로토콜 수준에서 서로 구별할수 없습니다.
3. PS는 CR과 C를 구별할수 없습니다.
*/
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"socr/challenge"
	"socr/challenge/scanner"
	"socr/relay"
	"socr/transport"
	"time"
)

const (
	// PS's ed25519 public key
	pubKey = "e27f276843a7479e9989654c58d0d39a72909f1c4b41e5fda5f095400446a832"
)

func sessionHandler(sess *transport.Session) {
	defer sess.Close()

	// send my message!!!
	err := sess.Send([]byte("how are you?"))
	if err != nil {
		fmt.Printf("send error: %s\n", err.Error())
		return
	}

	fmt.Println("message sent")

	for {
		n := sess.ReadAvailable()
		if n == 0 {
			time.Sleep(100 * time.Millisecond)
			continue
		}

		data, err := sess.Read(n)
		if err != nil {
			fmt.Printf("read error: %s\n", err.Error())
			return
		}

		fmt.Println(string(data))
	}
}

// start relay (client can be relay, but relay is not ps)
func startRelay(port uint16) {
	rCfg := &relay.Config{
		SAddr:   "127.0.0.1",
		TCPPort: port,
	}

	err := rCfg.Start()
	if err != nil {
		fmt.Printf("start relay error: %s\n", err.Error())
		return
	}
}

func main() {
	pub, err := hex.DecodeString(pubKey)
	if err != nil {
		fmt.Printf("decode to string error: %s\n", err.Error())
		return
	}

	// start scanner for find S
	ch := make(chan string, 100)
	sCfg := &scanner.Config{
		Rate:     100,
		CIDRs:    []string{"127.0.0.1/32"},
		ResultCh: ch,
		PubKey:   ed25519.PublicKey(pub),
	}

	err = sCfg.Start()
	if err != nil {
		fmt.Printf("(-) scanner error: %s\n", err.Error())
		return
	}

	for {
		addr := <-ch
		fmt.Printf("(+) the scanner found S: %s\n", addr)

		id, port, err := challenge.Request(addr, sCfg.PubKey)
		if err != nil {
			fmt.Printf("(-) challenge request error: %s\n", err.Error())
			continue
		}

		fmt.Printf("(+) accepted challenge reqeust: id=%x, port=%d\n", id, port)
		sess, err := transport.Connect(addr, port, id)
		if err != nil {
			fmt.Printf("(-) transport connect error: %s\n", err.Error())
			continue
		}

		//go startRelay(port)
		fmt.Printf("(+) connected transport server\n")

		sessionHandler(sess)
	}
}

/*
@rfc792 ➜ /workspaces/socr-network/cmd/client (main) $ go run main.go
2026/12/10 21:50:23 [+] accepted challenge reqeust: id=a6483209cd89cd52f78a545f1b4db659e969fae32c4c57b11380f86614bf6629d433f752c9d689aadabdfd0e589010ffd79995152630bd141ec22d17c49794ab, port=8080
message sent
*/
