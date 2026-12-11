package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"socr/challenge"
	"socr/ps"
	"socr/transport"
	"time"
)

const (
	ListenPort = 8080
	privKey    = "bbc705686c76ee2ec994d2bb411f33c68f9fb336c5adef61b413baa702e9b24be27f276843a7479e9989654c58d0d39a72909f1c4b41e5fda5f095400446a832"
)

func handler(sess *transport.Session) {
	defer sess.Close()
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
}

func main() {
	priv, err := hex.DecodeString(privKey)
	if err != nil {
		fmt.Printf("decode to string error: %s\n", err.Error())
		return
	}

	go transport.MaintainSessions()
	go ps.Listen(ListenPort, handler)
	challenge.Listen(ListenPort, ed25519.PrivateKey(priv))
}
