package utils

import (
	"fmt"
	"net"
)

func WriteAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return fmt.Errorf("write error: %w", err)
		}

		data = data[n:]
	}

	return nil
}
