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
root@myserver1:~/socr-network-main/cmd/ps# go run main.go
how are you?
*/

package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/rfc792/socr-network/ps"
	"github.com/rfc792/socr-network/transport"
)

const (
	ListenPort = 8080
	// format: [ed25519 private key:64][x25519 private key:32][x25519 public key:32]
	privKey = "d0e8d390809d984c3397fdf6898b369f010304cf6761fe4a22d41dc1775f76a973801786b73b04653835c6349c58ecb711386bec1456c0e243f88daa6f452bef8ace6a85aa5c0096da9788c41fb90d2e788dbbaaad2e0b19b9e17a39ba5d00837d334571cfb713df4f8ce1832b62490dd6942ea3e51282763b06cf8a40a05e2d"
)

func handler(sess *transport.Session) {
	defer sess.Close()
	fmt.Println(hex.EncodeToString(sess.RestorePubKey[:]))
	for {
		n := sess.ReadAvailable()
		if n == 0 {
			time.Sleep(100 * time.Millisecond)
			continue
		}

		data, err := sess.Read(n)
		if err != nil {
			fmt.Printf("read error: %s\n", err.Error())
			break
		}

		fmt.Println(string(data))
		break
	}

	sess.Send([]byte("i am good, thank you!"))
	select {}
}

func main() {
	priv, err := hex.DecodeString(privKey)
	if err != nil {
		fmt.Printf("hex decode strign error: %s\n", err.Error())
		return
	} else if len(priv) != 128 {
		fmt.Printf("invalid private key length: %d\n", len(priv))
	}

	cfg := &ps.Config{
		ListenPort:     ListenPort,
		SessionHandler: handler,
		XPubKey:        priv[96:128],
		XPrivKey:       priv[64:96],
		EPrivKey:       ed25519.PrivateKey(priv[:64]),
	}

	cfg.Start()
}
