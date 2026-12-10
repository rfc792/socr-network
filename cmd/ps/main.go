package main

import (
	"socr/challenge"
	"socr/ps"
	"socr/transport"
)

const (
	ListenPort = 8080
)

func main() {
	go transport.MaintainSessions()
	go ps.Listen(ListenPort)
	challenge.Listen(ListenPort)
}
