package main

import (
	"fmt"
	"log"
	"socr/challenge"
	"socr/transport"
)

func main() {
	id, port, err := challenge.Request("127.0.0.1")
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

	err = sess.Send([]byte("hello!"))
	if err != nil {
		fmt.Printf("send error: %s\n", err.Error())
		return
	}

	fmt.Println("message sent")
}

/*
@rfc792 ➜ /workspaces/socr-network/cmd/client (main) $ go run main.go
2026/12/10 21:50:23 [+] accepted challenge reqeust: id=a6483209cd89cd52f78a545f1b4db659e969fae32c4c57b11380f86614bf6629d433f752c9d689aadabdfd0e589010ffd79995152630bd141ec22d17c49794ab, port=8080
message sent
*/
