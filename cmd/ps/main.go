package main

import (
	"fmt"
	"socr/challenge"
	"socr/ps"
	"socr/transport"
	"time"
)

const (
	ListenPort = 8080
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
	go transport.MaintainSessions()
	go ps.Listen(ListenPort, handler)
	challenge.Listen(ListenPort)
}
