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

이런 창발적 동작 덕분에 네트워크의 자가 재생과 자가 형성을 유도 할 수 있습니다.

실행 결과:
root@myserver1:~/socr-network-main/cmd/client# go run main.go
(+) the scanner found S: 127.0.0.1
(+) accepted challenge reqeust: id=2b6307fc5a9055619d0f6765b7ffdd0b9372673b82191c546687c37f606362ebbaa54f385be93059b42db1c6c63f69ffdbde6b564b022cd165dab49711520aa9, port=8080
(+) connected transport server
message sent
i am good, thank you!
*/
package main

import (
	"context"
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
	// format: [ed25519 public key:32][x25519 public key:32]
	pubKey = "73801786b73b04653835c6349c58ecb711386bec1456c0e243f88daa6f452bef7d334571cfb713df4f8ce1832b62490dd6942ea3e51282763b06cf8a40a05e2d"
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
			if !sess.IsConnected() {
				return
			}

			time.Sleep(100 * time.Millisecond)
			continue
		}

		data, err := sess.Read(n)
		if err != nil {
			fmt.Printf("read error: %s\n", err.Error())
			return
		}

		fmt.Println(string(data))
		break
	}
}

// start relay (client can be relay, but relay is not ps)
func startRelay(addr string, port uint16) (context.CancelFunc, error) {
	cfg := &relay.Config{
		SAddr:   addr,
		TCPPort: port,
	}

	cancel, err := cfg.Start()
	if err != nil {
		return nil, fmt.Errorf("start relay error: %w", err)
	}

	return cancel, nil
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
		Delay:    100,
		CIDRs:    []string{"158.247.251.0/24"}, // S가 존재할 가능성이 높은 CIDR들
		ResultCh: ch,
		PubKey:   ed25519.PublicKey(pub[:32]),
	}

	err = sCfg.Start()
	if err != nil {
		fmt.Printf("(-) scanner error: %s\n", err.Error())
		return
	}

	for {
		addr := <-ch
		fmt.Printf("(+) the scanner found S: %s\n", addr)

		id, port, err := challenge.Request(addr, ed25519.PublicKey(pub[:32]), false)
		if err != nil {
			fmt.Printf("(-) challenge request error: %s\n", err.Error())
			continue
		}
		fmt.Printf("(+) accepted challenge reqeust: id=%x, port=%d\n", id, port)

		cCfg := &transport.Config{
			Addr:   addr,
			Port:   port,
			ID:     id,
			PubKey: pub[32:],
		}

		sess, err := cCfg.Connect()
		if err != nil {
			fmt.Printf("(-) transport connect error: %s\n", err.Error())
			continue
		}
		fmt.Printf("(+) connected transport server\n")

		cancel, err := startRelay(addr, port)
		if err != nil {
			fmt.Printf("(-) start relay error: %s\n", err.Error())
		}

		sessionHandler(sess)
		if err == nil {
			cancel()
		}
	}
}
