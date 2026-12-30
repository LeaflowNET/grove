package mount

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

type issuer struct {
	ca        *x509.Certificate
	key       *ecdsa.PrivateKey
	seq       uint64
	modify    func(*Lease)
	revoked   string
	transient bool
}

func (i *issuer) Issue(ctx context.Context, scope Scope, prior string, request []byte) (Lease, error) {
	if prior != "" && i.transient {
		i.transient = false
		return Lease{}, errTransient
	}
	if prior != "" && i.revoked == "wait" {
		<-ctx.Done()
		return Lease{}, ctx.Err()
	}
	block, _ := pem.Decode(request)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return Lease{}, ErrUnavailable
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return Lease{}, ErrUnavailable
	}
	i.seq++
	now := time.Now().Truncate(time.Second)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i.seq + 1)), NotBefore: now, NotAfter: now.Add(time.Minute), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	data, err := x509.CreateCertificate(rand.Reader, leaf, i.ca, csr.PublicKey, i.key)
	if err != nil {
		return Lease{}, err
	}
	l := Lease{Scope: scope, ID: "session", BindingID: "binding", Revision: 1, Sequence: i.seq, ServerName: "nfs.internal", ExportPath: "/volume", Address: netip.MustParseAddrPort("10.1.0.4:2049"), CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data}), RenewAt: now.Add(30 * time.Second), ExpiresAt: leaf.NotAfter}
	if i.modify != nil {
		i.modify(&l)
	}
	return l, nil
}
func (i *issuer) Revoke(_ context.Context, id string) error { i.revoked = id; return nil }

func TestLeaseRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now, NotAfter: now.Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		ca, err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		auth := &issuer{ca: ca, key: key}
		scope := Scope{FileSystemID: "fs", MountTargetID: "mt", AccessPointID: "ap", Subject: "pod", ReadOnly: true}
		start := func() *Session {
			s, e := Open(t.Context(), scope, roots, auth)
			if e != nil {
				t.Fatal(e)
			}
			return s
		}
		for _, address := range []string{"10.1.0.4:8443", "[fd00::1%eth0]:2049", "192.0.2.1:2049"} {
			auth.modify = func(l *Lease) { l.Address = netip.MustParseAddrPort(address) }
			if _, err := Open(t.Context(), scope, roots, auth); err == nil {
				t.Fatalf("accepted invalid target %s", address)
			}
		}
		auth.modify = nil
		s := start()
		openStream := func() net.Conn {
			t.Helper()
			local, remote := net.Pipe()
			t.Cleanup(func() { local.Close(); remote.Close() })
			_, err := s.dial(t.Context(), func(d *tls.Dialer, _ context.Context, network, address string) (net.Conn, error) {
				if network != "tcp" || address != "10.1.0.4:2049" || d.Config.MinVersion != tls.VersionTLS13 || d.Config.ServerName != "nfs.internal" {
					t.Fatal("unexpected NFS transport")
				}
				return local, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			return remote
		}
		checkClosed := func(c net.Conn) {
			t.Helper()
			if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil && err != io.ErrClosedPipe {
				t.Fatal(err)
			}
			if _, err := c.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("connection survived lease: %v", err)
			}
		}
		oldPeer := openStream()
		original := s.config
		time.Sleep(30 * time.Second)
		if err := s.refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		if original.Certificates[0].PrivateKey == s.config.Certificates[0].PrivateKey {
			t.Fatal("key reused")
		}
		time.Sleep(31 * time.Second)
		synctest.Wait()
		checkClosed(oldPeer)
		if s.closed {
			t.Fatal("old expiry terminated new lease")
		}
		for _, f := range []func(*Lease){func(l *Lease) { l.Scope.ReadOnly = false }, func(l *Lease) { l.Revision++ }, func(l *Lease) { l.ExportPath = "/" }, func(l *Lease) { l.Sequence = 1 }, func(l *Lease) { l.ExpiresAt = l.ExpiresAt.Add(time.Hour) }} {
			auth.modify = f
			if s.refresh(t.Context()) == nil {
				t.Fatal("unexpected lease accepted")
			}
		}
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if !s.closed || s.config != nil {
			t.Fatal("expired client retained")
		}
		auth.modify = nil
		s = start()
		auth.transient = true
		priorSeq := auth.seq
		retryDone := make(chan error, 1)
		go func() { retryDone <- s.Run(t.Context()) }()
		synctest.Wait()
		time.Sleep(32 * time.Second)
		synctest.Wait()
		if s.closed || auth.seq != priorSeq+1 {
			t.Fatal("transient renewal did not recover")
		}
		if err := s.Revoke(t.Context()); err != nil {
			t.Fatal(err)
		}
		<-retryDone
		auth.modify = nil
		s = start()
		peer := openStream()
		auth.revoked = "wait"
		done := make(chan error, 1)
		go func() { done <- s.Run(t.Context()) }()
		synctest.Wait()
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if err := s.Revoke(t.Context()); err != nil || auth.revoked != "session" {
			t.Fatal("revoke failed")
		}
		checkClosed(peer)
		if <-done == nil {
			t.Fatal("unexpected successful return")
		}
		if _, err = s.Dial(t.Context()); err == nil {
			t.Fatal("revoked dial accepted")
		}
	})
}
