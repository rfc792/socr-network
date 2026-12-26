/*
Discovery Helper은 S 탐색을 대신해서 수행하고, 그 결과를 C에게 공유해주는 서버 입니다..
외부 의존성 없이 자체적으로 정보를 만들수있고, 필요에 따라 C가 직접 S를 탐색하는것도 가능하지만, 보다 효율적인 탐색을 돕기 위한 서버 입니다.
*/
package helper

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/rfc792/socr-network/challenge"
	"github.com/rfc792/socr-network/discovery/scanner"
	"github.com/rfc792/socr-network/utils"
)

type Config struct {
	ListenAddr string

	Delay  uint
	CIDRs  []string
	PubKey ed25519.PublicKey

	cancel context.CancelFunc
}

var (
	mu      sync.Mutex
	results = []string{}
)

func fetchS() string {
	mu.Lock()
	defer mu.Unlock()

	if len(results) == 0 {
		return ""
	}

	return results[rand.IntN(len(results))]
}

func deleteS(addr string) {
	mu.Lock()
	defer mu.Unlock()

	for i, s := range results {
		if s == addr {
			results = append(results[:i], results[i+1:]...)
			return
		}
	}
}

func (cfg *Config) checkS(addr string) {
	_, _, err := challenge.Request(addr, cfg.PubKey, true)
	if err != nil {
		deleteS(addr)
	}
}

func (cfg *Config) resultHandler(ctx context.Context, resultCh chan string) {
	for {
		select {
		case <-ctx.Done():
			return
		case addr := <-resultCh:
			{
				mu.Lock()
				results = append(results, addr)
				mu.Unlock()
			}
		default:
			{
				mu.Lock()
				for _, addr := range results {
					go cfg.checkS(addr)
				}
				mu.Unlock()

				time.Sleep(5 * time.Second)
			}
		}
	}
}

func (cfg *Config) newConnection(conn net.Conn) {
	defer conn.Close()

	addr := fetchS()
	if addr == "" {
		return
	}

	_, _, err := challenge.Request(addr, cfg.PubKey, true)
	if err != nil {
		return
	}

	utils.WriteAll(conn, []byte(addr))
}

func listenCancelHandler(ctx context.Context, ln net.Listener) {
	<-ctx.Done()
	ln.Close()
}

func (cfg *Config) listenHelper(ctx context.Context, ln net.Listener) {
	go listenCancelHandler(ctx, ln)

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}

		go cfg.newConnection(conn)
	}
}

func (cfg *Config) scannerHandler(ctx context.Context, scfg *scanner.Config) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
			{
				if !scfg.IsAlive() {
					err := scfg.Start()
					if err != nil {
						cfg.cancel()
						return
					}
				}

				time.Sleep(1 * time.Second)
				continue
			}
		}
	}
}

func (cfg *Config) Stop() {
	cfg.cancel()
}

func (cfg *Config) Start() error {
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen error: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cfg.cancel = cancel

	resultCh := make(chan string, 100)
	go cfg.resultHandler(ctx, resultCh)

	scfg := &scanner.Config{
		Delay:    cfg.Delay,
		CIDRs:    cfg.CIDRs,
		PubKey:   cfg.PubKey,
		ResultCh: resultCh,
	}

	err = scfg.Start()
	if err != nil {
		return fmt.Errorf("start scanner error: %w", err)
	}

	go cfg.listenHelper(ctx, ln)
	go cfg.scannerHandler(ctx, scfg)

	return nil
}
