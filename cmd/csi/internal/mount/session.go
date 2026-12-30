// Package mount manages one authenticated NFS transport per workload mount.
// It has no listener or node-wide credentials. The caller owns the isolated
// NFS socket and must not share it with other workload identities.
package mount

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"
)

var errTransient = errors.New("mount issuer temporarily unavailable")
var ErrUnavailable = errors.New("mount authorization unavailable")

type Scope struct {
	FileSystemID, AccessPointID, MountTargetID, Subject string
	ReadOnly                                            bool
}
type Lease struct {
	Scope                                 Scope
	ID, BindingID, ServerName, ExportPath string
	Revision, Sequence                    uint64
	Address                               netip.AddrPort
	CertificatePEM                        []byte
	RenewAt, ExpiresAt                    time.Time
}

// Authority authenticates a workload and binds a new public key to one
// session. An empty session ID requests creation. Renewals must never widen
// the original authority. A denial terminates local admission immediately.
type Authority interface {
	Issue(context.Context, Scope, string, []byte) (Lease, error)
	Revoke(context.Context, string) error
}

type Session struct {
	authority   Authority
	scope       Scope
	roots       *x509.CertPool
	renew       sync.Mutex
	cancelIssue context.CancelFunc
	mu          sync.Mutex
	lease       Lease
	config      *tls.Config
	active      map[*stream]struct{}
	expiry      *time.Timer
	stopped     chan struct{}
	closed      bool
}

type stream struct {
	net.Conn
	session *Session
	once    sync.Once
	timer   *time.Timer
}

func (c *stream) Close() error {
	var err error
	c.once.Do(func() {
		c.session.mu.Lock()
		if c.timer != nil {
			c.timer.Stop()
		}
		delete(c.session.active, c)
		c.session.mu.Unlock()
		err = c.Conn.Close()
	})
	return err
}

func Open(ctx context.Context, scope Scope, roots *x509.CertPool, authority Authority) (*Session, error) {
	if authority == nil || roots == nil || scope.FileSystemID == "" || scope.MountTargetID == "" || scope.Subject == "" {
		return nil, ErrUnavailable
	}
	s := &Session{authority: authority, scope: scope, roots: roots.Clone(), active: make(map[*stream]struct{}), stopped: make(chan struct{})}
	if err := s.refresh(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Session) refresh(ctx context.Context) error {
	s.renew.Lock()
	defer s.renew.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s.mu.Lock()
	s.cancelIssue = cancel
	old := s.lease
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return ErrUnavailable
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return err
	}
	next, err := s.authority.Issue(ctx, s.scope, old.ID, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	if err != nil {
		return err
	}
	now := time.Now()
	if next.Scope != s.scope || next.ID == "" || next.BindingID == "" || next.Revision == 0 || next.Sequence == 0 ||
		!next.Address.Addr().IsPrivate() || next.Address.Port() != 2049 || next.Address.Addr().Zone() != "" || next.ServerName == "" || strings.ContainsAny(next.ServerName, "*/: ") ||
		!path.IsAbs(next.ExportPath) || path.Clean(next.ExportPath) != next.ExportPath || next.Scope.AccessPointID != "" && next.ExportPath == "/" || strings.ContainsAny(next.ExportPath, "\\\x00\r\n ") ||
		!next.RenewAt.After(now) || !next.RenewAt.Before(next.ExpiresAt) || next.ExpiresAt.After(now.Add(15*time.Minute)) {
		return ErrUnavailable
	}
	if old.ID != "" && (next.ID != old.ID || next.BindingID != old.BindingID || next.Revision != old.Revision ||
		next.Sequence <= old.Sequence || next.ServerName != old.ServerName || next.Address != old.Address ||
		next.ExportPath != old.ExportPath || !next.ExpiresAt.After(old.ExpiresAt)) {
		return ErrUnavailable
	}
	block, rest := pem.Decode(next.CertificatePEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return ErrUnavailable
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA || now.Before(leaf.NotBefore) || next.ExpiresAt.After(leaf.NotAfter) {
		return ErrUnavailable
	}
	public, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !public.Equal(&key.PublicKey) {
		return ErrUnavailable
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: s.roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return ErrUnavailable
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: next.ServerName, RootCAs: s.roots, Certificates: []tls.Certificate{{Certificate: [][]byte{block.Bytes}, PrivateKey: key, Leaf: leaf}}}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || ctx.Err() != nil || !time.Now().Before(next.RenewAt) || old.ID != "" && !time.Now().Before(old.ExpiresAt) {
		return ErrUnavailable
	}
	if s.expiry != nil {
		s.expiry.Stop()
	}
	s.lease, s.config = next, conf
	s.expiry = time.AfterFunc(time.Until(next.ExpiresAt), func() { s.stop(next.Sequence) })
	return nil
}

func (s *Session) stop(sequence uint64) {
	s.mu.Lock()
	if s.closed || sequence != 0 && sequence != s.lease.Sequence {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.stopped)
	if s.cancelIssue != nil {
		s.cancelIssue()
	}
	if s.expiry != nil {
		s.expiry.Stop()
	}
	s.config = nil
	var active []*stream
	for c := range s.active {
		active = append(active, c)
	}
	s.mu.Unlock()
	for _, c := range active {
		_ = c.Close()
	}
}

// Run owns renewal. Connections already established under the previous
// lease keep their original hard deadline. NFS reconnects with the new key.
func (s *Session) Run(ctx context.Context) error {
	defer s.stop(0)
	var backoff time.Duration
	for {
		s.mu.Lock()
		delay := max(backoff, time.Until(s.lease.RenewAt))
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return ErrUnavailable
		}
		select {
		case <-s.stopped:
			return ErrUnavailable
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
			if err := s.refresh(ctx); err != nil {
				// The independent expiry timer remains authoritative during issuer outages.
				if !errors.Is(err, errTransient) {
					return err
				}
				backoff = min(15*time.Second, max(time.Second, 2*backoff))
				continue
			}
			backoff = 0
		}
	}
}

func (s *Session) Dial(ctx context.Context) (net.Conn, error) {
	return s.dial(ctx, (*tls.Dialer).DialContext)
}

func (s *Session) dial(ctx context.Context, connect func(*tls.Dialer, context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	s.mu.Lock()
	l, config := s.lease, s.config
	s.mu.Unlock()
	if config == nil || !time.Now().Before(l.ExpiresAt) {
		return nil, ErrUnavailable
	}
	deadline, cancel := context.WithDeadline(ctx, l.ExpiresAt)
	defer cancel()
	dialer := tls.Dialer{Config: config, NetDialer: &net.Dialer{Timeout: 10 * time.Second}}
	conn, err := connect(&dialer, deadline, "tcp", l.Address.String())
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.closed || s.lease.Sequence != l.Sequence || !time.Now().Before(l.ExpiresAt) {
		s.mu.Unlock()
		_ = conn.Close()
		return nil, ErrUnavailable
	}
	c := &stream{Conn: conn, session: s}
	s.active[c] = struct{}{}
	c.timer = time.AfterFunc(time.Until(l.ExpiresAt), func() { _ = c.Close() })
	s.mu.Unlock()
	return c, nil
}

func (s *Session) Revoke(ctx context.Context) error {
	s.stop(0)
	// stop irreversibly fences any late renewal. Revocation must not wait
	// behind an unavailable issuer. The remote barrier covers the session ID.
	s.mu.Lock()
	id := s.lease.ID
	s.mu.Unlock()
	return s.authority.Revoke(ctx, id)
}
