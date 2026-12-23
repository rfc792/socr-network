package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/rfc792/socr-network/challenge"
	"github.com/rfc792/socr-network/discovery/scanner"
	"github.com/rfc792/socr-network/relay"
	"github.com/rfc792/socr-network/transport"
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
