package mount

import (
	"context"
	"io"
	"net"
	"sync"
)

func (s *Session) Path() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ""
	}
	return s.lease.ExportPath
}

// Relay owns a loopback listener in the CSI Pod network namespace. Each
// kernel TCP connection has a separate TLS connection and hard deadline.
func (s *Session) Relay(ctx context.Context, listener net.Listener) error {
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	defer listener.Close()
	go func() { _ = s.Run(life); cancel() }()
	stop := context.AfterFunc(life, func() { listener.Close() })
	defer stop()
	slots := make(chan struct{}, 32)
	for {
		client, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			client.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer client.Close()
			upstream, err := s.Dial(life)
			if err != nil {
				return
			}
			defer upstream.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			transfer := func(dst, src net.Conn) {
				defer wg.Done()
				_, _ = io.Copy(dst, src)
				client.Close()
				upstream.Close()
			}
			go transfer(client, upstream)
			go transfer(upstream, client)
			wg.Wait()
		}()
	}
}
