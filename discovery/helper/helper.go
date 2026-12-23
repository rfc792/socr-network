/*
Discovery Helper은 S 탐색을 대신해서 수행하고, 그 결과를 C에게 공유해주는 서버 입니다..
외부 의존성 없이 자체적으로 정보를 만들수있고, 필요에 따라 C가 직접 S를 탐색하는것도 가능하지만, 보다 효율적인 탐색을 돕기 위한 서버 입니다.
*/

package helper

import (
	"fmt"
	"net"

	"github.com/rfc792/socr-network/discovery/scanner"
)

type Config struct {
	ListenAddr string
	config     scanner.Config
}

func (cfg *Config) Start() error {
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen error: %w", err)
	}
	defer ln.Close()

	return nil
}
