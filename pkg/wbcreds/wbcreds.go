// Package wbcreds fetches short-lived TURN credentials from WB Chat
// (chat.wb.ru, Wildberries messenger) P2P calls.
//
// How it works: starting a 1-to-1 audio call (initiateCall) returns an
// rtcConfig with a coturn TURN server (176.101.92.167:3478, realm
// wb-stream-turn-1.wb.ru) and TURN REST credentials valid for ~3 hours.
// The call is cancelled right away (cancelCall); the credentials stay valid.
//
// The callee gets a short missed call each time. Calling yourself is rejected
// ("caller and callee must differ"), so a second WB account is needed.
package wbcreds

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const DefaultBaseURL = "https://chat.wb.ru/api/vcs/v1/p2p/"

// Session is a WB ID web session. All three values are cookies of
// chat.wb.ru after logging in with a phone number:
//
//	wbid-sdk-access-token   -> AccessToken (JWT, lives ~30 days)
//	wbid-sdk-validation-key -> ValidationKey (httpOnly)
//	device_id               -> DeviceID
//
// IMPORTANT: the JWT has a claim "validation_key" = sha256(ValidationKey).
// If the validation-key cookie is not sent, the API works only for ~15
// minutes after the browser was active, then answers
// 401 {"message":"Token validation failed","code":16}.
type Session struct {
	AccessToken   string `json:"access_token"`
	ValidationKey string `json:"validation_key"`
	DeviceID      string `json:"device_id"`
}

// Creds is one TURN credential set.
type Creds struct {
	URLs     []string  `json:"urls"`     // e.g. turn:176.101.92.167:3478?transport=udp
	Address  string    `json:"address"`  // host:port of the FIRST turn: URL (the pool's fallback when Addresses is empty)
	Username string    `json:"username"` // "<unix_expiry>:<userId>"
	Password string    `json:"password"`
	Expires  time.Time `json:"expires"`

	// Addresses is EVERY turn: URL of the answer, deduplicated, in the
	// answer's order — one credential authenticates on all of them (WB
	// hands the relays out as one iceServer set, exactly as VK does).
	// The pool dials them one after another: a relay that answers the
	// Allocate but refuses the permission toward the tunnel's server is
	// skipped for THIS credential, and the next address is tried with the
	// same username/password (2026-10-28: WB's .168 allocated fine and
	// answered 403 to CreatePermission; keeping only the first address made
	// that look like a dead credential, so every slot was invalidated and
	// the next mint named .168 again).
	Addresses []string `json:"addresses,omitempty"`
}

type Client struct {
	Session   Session
	BaseURL   string
	UserAgent string
	HTTP      *http.Client
	// HostIPs, when it holds the BaseURL's host, replaces DNS for that
	// host: TCP is dialed to the pre-resolved IPs in order while TLS SNI
	// and the Host header keep the real hostname (net/http verifies the
	// certificate against the URL's host, not the dialed address). The
	// iOS extension has no usable DNS before setTunnelNetworkSettings —
	// the app pre-resolves chat.wb.ru and hands the IPs over, exactly as
	// the VK dialer does (pkg/proxy/utls.go SetVKHostIPs).
	HostIPs map[string][]string
}

func New(s Session) *Client {
	return &Client{
		Session:   s,
		BaseURL:   DefaultBaseURL,
		UserAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
		HTTP:      &http.Client{Timeout: 20 * time.Second},
	}
}

// httpClient returns the HTTP client to use, with a pre-resolving dialer
// swapped in when HostIPs covers the BaseURL's host. TLS keeps the
// hostname: net/http's transport handshakes against the request URL's
// host, not the dialed address, so the certificate is still verified
// against chat.wb.ru.
func (c *Client) httpClient() *http.Client {
	h := c.HTTP
	if h == nil {
		h = &http.Client{Timeout: 20 * time.Second}
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return h
	}
	ips := c.HostIPs[u.Hostname()]
	if len(ips) == 0 {
		return h
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	t := &http.Transport{
		// Per-IP connect timeout: walking the whole A-record set must
		// stay well under the outer 20s request budget.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			d.Timeout = 8 * time.Second
			var lastErr error
			for _, ip := range ips {
				conn, derr := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			if lastErr == nil {
				lastErr = errors.New("wbcreds: no pre-resolved IPs for " + addr)
			}
			return nil, lastErr
		},
	}
	return &http.Client{Transport: t, Timeout: h.Timeout}
}

// APIError is a non-2xx answer from chat.wb.ru.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string { return fmt.Sprintf("wb api: HTTP %d: %s", e.Status, e.Body) }

// calleeRejectionWords are the message fragments WB uses when it rejects the
// CALLEE id rather than the session. WB answers these with HTTP 401 (code 16)
// too, so the status alone cannot tell them apart from an expired session —
// measured 2026-10-23: a wrong callee id came back as
// `401 {"message":"contact not found: 151559540","code":16}`, which the app
// reported as "the session was rejected — log in again".
//
// "contact not found": the id is not a WB Chat contact of this account.
// "caller and callee must differ": the user passed their own id.
// "permission denied": the id exists but may not be called.
var calleeRejectionWords = []string{
	"contact not found",
	"caller and callee must differ",
	"permission denied",
}

func (e *APIError) isCalleeRejection() bool {
	body := strings.ToLower(e.Body)
	for _, w := range calleeRejectionWords {
		if strings.Contains(body, w) {
			return true
		}
	}
	return false
}

// IsAuthError reports whether the session must be renewed (log in again). A
// 401 whose body is a CALLEE rejection is NOT one: the session is fine and the
// user id in the request is wrong (see IsCalleeError).
func IsAuthError(err error) bool {
	var a *APIError
	if !errors.As(err, &a) || a.Status != http.StatusUnauthorized {
		return false
	}
	return !a.isCalleeRejection()
}

// IsCalleeError reports a business rejection of the callee id — not of the
// session: WB answered "contact not found", "caller and callee must differ"
// or "permission denied". Such an error must neither latch the re-login state
// nor tell the user to log in again.
func IsCalleeError(err error) bool {
	var a *APIError
	return errors.As(err, &a) && a.isCalleeRejection()
}

func (c *Client) post(ctx context.Context, method string, body any, out any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+method, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Session.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://chat.wb.ru")
	req.Header.Set("Referer", "https://chat.wb.ru/")
	req.Header.Set("User-Agent", c.UserAgent)
	// The browser sends ALL of its chat.wb.ru cookies on every API call —
	// including the access-token JWT itself — while the Authorization: Bearer
	// header is what the docs describe. Middleware may also read the token
	// from the wbid-sdk-access-token cookie; omitting it looks to the server
	// exactly like a broken session (401), so mirror the browser's shape.
	cookie := "wbid-sdk-access-token=" + c.Session.AccessToken +
		"; wbid-sdk-validation-key=" + c.Session.ValidationKey
	if c.Session.DeviceID != "" {
		cookie += "; device_id=" + c.Session.DeviceID
	}
	req.Header.Set("Cookie", cookie)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return &APIError{Status: resp.StatusCode, Body: strings.TrimSpace(string(data))}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

type iceServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username"`
	Credential string   `json:"credential"`
}

type initiateResp struct {
	CallID    string `json:"callId"`
	RTCConfig struct {
		ICEServers []iceServer `json:"iceServers"`
	} `json:"rtcConfig"`
}

// Fetch starts an audio call to calleeID, takes the TURN credentials from
// the answer and cancels the call.
func (c *Client) Fetch(ctx context.Context, calleeID string) (*Creds, error) {
	var r initiateResp
	err := c.post(ctx, "calls:initiateCall", map[string]any{
		"calleeId":       calleeID,
		"callType":       "CALL_TYPE_AUDIO",
		"idempotencyKey": uuid4(),
	}, &r)
	if err != nil {
		return nil, err
	}
	if r.CallID != "" {
		// Cancel right away so the call does not ring. Errors are not fatal:
		// the credentials are already issued.
		_ = c.post(ctx, "calls:cancelCall", map[string]any{"callId": r.CallID, "expectedVersion": "1"}, nil)
	}
	for _, s := range r.RTCConfig.ICEServers {
		if s.Username == "" || s.Credential == "" {
			continue
		}
		cr := &Creds{URLs: s.URLs, Username: s.Username, Password: s.Credential}
		// EVERY turn: URL, not just the first: one username authenticates
		// on all of them, and a relay that answers the Allocate but refuses
		// the permission is only skippable if the pool knows the others.
		// query (`?transport=udp`) is stripped; order kept, dups dropped.
		seen := make(map[string]bool, len(s.URLs))
		for _, u := range s.URLs {
			if !strings.HasPrefix(u, "turn:") {
				continue
			}
			a := strings.SplitN(strings.TrimPrefix(u, "turn:"), "?", 2)[0]
			if a == "" || seen[a] {
				continue
			}
			seen[a] = true
			cr.Addresses = append(cr.Addresses, a)
		}
		if len(cr.Addresses) > 0 {
			cr.Address = cr.Addresses[0]
		}
		if i := strings.IndexByte(s.Username, ':'); i > 0 {
			if ts, err := strconv.ParseInt(s.Username[:i], 10, 64); err == nil {
				cr.Expires = time.Unix(ts, 0)
			}
		}
		return cr, nil
	}
	return nil, errors.New("wb api: no TURN server in rtcConfig.iceServers")
}

// TokenExpiry returns the "exp" of the access token JWT.
func (s Session) TokenExpiry() (time.Time, error) {
	claims, err := s.claims()
	if err != nil {
		return time.Time{}, err
	}
	exp, _ := claims["exp"].(float64)
	if exp == 0 {
		return time.Time{}, errors.New("no exp claim")
	}
	return time.Unix(int64(exp), 0), nil
}

// UserID returns the WB user id of this session (claim "user" or "sub").
// This is the id another person puts as calleeId.
func (s Session) UserID() (string, error) {
	claims, err := s.claims()
	if err != nil {
		return "", err
	}
	for _, k := range []string{"user", "sub"} {
		if v, ok := claims[k].(string); ok && v != "" {
			return v, nil
		}
	}
	return "", errors.New("no user id in token")
}

// Check verifies that ValidationKey matches the token (sha256 claim).
func (s Session) Check() error {
	claims, err := s.claims()
	if err != nil {
		return err
	}
	want, _ := claims["validation_key"].(string)
	sum := sha256.Sum256([]byte(s.ValidationKey))
	if want != "" && !strings.EqualFold(want, hex.EncodeToString(sum[:])) {
		return errors.New("validation_key cookie does not match the access token")
	}
	return nil
}

func (s Session) claims() (map[string]any, error) {
	parts := strings.Split(s.AccessToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("access token is not a JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, err
	}
	m := map[string]any{}
	return m, json.Unmarshal(raw, &m)
}

func uuid4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
