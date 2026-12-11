package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"log"
	"socr/challenge"
	"socr/transport"
	"time"
)

const (
	// PS's ed25519 public key
	pubKey = "e27f276843a7479e9989654c58d0d39a72909f1c4b41e5fda5f095400446a832"
)

func main() {
	pub, err := hex.DecodeString(pubKey)
	if err != nil {
		fmt.Printf("decode to string error: %s\n", err.Error())
		return
	}

	id, port, err := challenge.Request("127.0.0.1", ed25519.PublicKey(pub))
	if err != nil {
		fmt.Printf("challenge reqeust error: %s\n", err.Error())
		return
	}

	log.Printf("[+] accepted challenge reqeust: id=%x, port=%d\n", id, port)

	sess, err := transport.Connect("127.0.0.1", port, id)
	if err != nil {
		fmt.Printf("transport connect error: %s\n", err.Error())
		return
	}
	defer sess.Close()

	// start relay (client can be relay, but relay is not ps)
	/*cfg := &relay.Config{
		SAddr:   "127.0.0.1",
		TCPPort: port,
	}

	err = cfg.Start()
	if err != nil {
		fmt.Printf("start relay error: %s\n", err.Error())
		return
	}*/

	// send my message!!!
	err = sess.Send([]byte("how are you?"))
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

/*
@rfc792 ➜ /workspaces/socr-network/cmd/client (main) $ go run main.go
2026/12/10 21:50:23 [+] accepted challenge reqeust: id=a6483209cd89cd52f78a545f1b4db659e969fae32c4c57b11380f86614bf6629d433f752c9d689aadabdfd0e589010ffd79995152630bd141ec22d17c49794ab, port=8080
message sent
*/
