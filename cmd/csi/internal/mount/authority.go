package mount

import (
	"context"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"bytes"
	"encoding/json"
	"io"
	"net/url"
)

// ProjectAuthority uses only the tenant's public REST credentials. A fresh
// token is read for each operation, including renewal and cleanup.
type ProjectAuthority struct {
	Token func(context.Context) (string, error)
}

var resourceID = regexp.MustCompile(`^(fs|fsap|fsmt)_[0-7][0-9a-hjkmnp-tv-z]{25}$`)
var sessionID = regexp.MustCompile(`^fsms_[0-7][0-9a-hjkmnp-tv-z]{25}$`)

func (a ProjectAuthority) Issue(ctx context.Context, s Scope, prior string, csr []byte) (Lease, error) {
	if a.Token == nil || !validResource(s.AccessPointID, "fsap_") || !validResource(s.MountTargetID, "fsmt_") || !validResource(s.FileSystemID, "fs_") || prior != "" && !sessionID.MatchString(prior) {
		return Lease{}, ErrUnavailable
	}
	token, err := a.Token(ctx)
	if err != nil || token == "" {
		return Lease{}, ErrUnavailable
	}
	req := mountRequest{Subject: s.Subject, ReadOnly: s.ReadOnly, AccessPointID: s.AccessPointID, SessionID: prior, CertificateRequest: string(csr)}
	res, err := issueMount(ctx, token, s.FileSystemID, s.MountTargetID, req)
	if err != nil {
		return Lease{}, err
	}
	if !sessionID.MatchString(res.ID) {
		return Lease{}, ErrUnavailable
	}
	addr, err := netip.ParseAddrPort(res.Address)
	if err != nil {
		return Lease{}, ErrUnavailable
	}
	return Lease{Scope: s, ID: res.ID, Address: addr, BindingID: res.BindingID, Revision: res.Revision, Sequence: res.Sequence, ServerName: res.ServerName, ExportPath: res.ExportPath, CertificatePEM: []byte(res.Certificate), RenewAt: res.RenewAt, ExpiresAt: res.ExpiresAt}, nil
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (a ProjectAuthority) Revoke(ctx context.Context, id string) error {
	if a.Token == nil || !sessionID.MatchString(id) {
		return ErrUnavailable
	}
	token, err := a.Token(ctx)
	if err != nil || token == "" {
		return ErrUnavailable
	}
	if request(ctx, http.MethodDelete, "/api/v1/mount-sessions/"+id, token, nil, nil) != nil {
		return ErrUnavailable
	}
	return nil
}

type mountRequest struct {
	AccessPointID      string `json:"access_point_id"`
	SessionID          string `json:"session_id,omitempty"`
	Subject            string `json:"subject"`
	ReadOnly           bool   `json:"read_only"`
	CertificateRequest string `json:"certificate_request"`
}

type mountSession struct {
	ID          string    `json:"id"`
	BindingID   string    `json:"binding_id"`
	Revision    uint64    `json:"binding_revision"`
	Sequence    uint64    `json:"sequence"`
	Address     string    `json:"address"`
	ServerName  string    `json:"server_name"`
	ExportPath  string    `json:"export_path"`
	Certificate string    `json:"certificate"`
	RenewAt     time.Time `json:"renew_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func issueMount(ctx context.Context, token, fs, target string, in mountRequest) (mountSession, error) {
	var out mountSession
	path := "/api/v1/file-systems/" + url.PathEscape(fs) + "/mount-targets/" + url.PathEscape(target) + "/mount-sessions"
	err := request(ctx, http.MethodPost, path, token, in, &out)
	return out, err
}

func request(ctx context.Context, method, path, token string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return ErrUnavailable
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://filestorage.leaflow.cloud"+path, body)
	if err != nil {
		return ErrUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirect}
	res, err := client.Do(req)
	if err != nil {
		return errTransient
	}
	defer res.Body.Close()
	if method == http.MethodDelete {
		switch res.StatusCode {
		case 200, 202, 204, 404:
			return nil
		}
		return ErrUnavailable
	}
	if res.StatusCode == 429 || res.StatusCode >= 500 {
		return errTransient
	}
	if res.StatusCode != 200 && res.StatusCode != 201 {
		return ErrUnavailable
	}
	return json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(out)
}

func validResource(id, prefix string) bool {
	return strings.HasPrefix(id, prefix) && resourceID.MatchString(id)
}
