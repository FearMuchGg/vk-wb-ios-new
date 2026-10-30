// SPDX-License-Identifier: GPL-3.0-only

package proxy

// WB (Wildberries, chat.wb.ru) account cred path — the third auth mode
// beside the anonymous VK Calls path and VK cookie auth. Enabled from the
// bridge (wgSetWBAuth) with a session harvested from chat.wb.ru in the
// app's WKWebView (cookies wbid-sdk-access-token / wbid-sdk-validation-key
// / device_id — see pkg/wbcreds) and the user id of a SECOND WB account:
// an audio call is initiated to it and cancelled at once, and the TURN
// credentials the call's rtcConfig carries stay valid for ~3 hours.
// Calling yourself is rejected ("caller and callee must differ"), hence
// the second account.
//
// Every initiateCall is a missed call on a live person's phone, so the
// mint is aggressively cached. wbCredForSlot holds wbMu across the WHOLE
// fetch, which doubles as a single-flight: the cold start's concurrent
// slot fetches queue on the mutex and the losers take the winner's cache,
// so a cold pool costs ONE call, not one per slot. A minted cred set is
// reused while more than wbCredsReuseBuffer of its life remains, and the
// pool's own disk cache (mode "wb") carries it across tunnel restarts.
//
// WB has no per-identity allocation quota (309 allocations passed on one
// cred set), so the pool's usual shape is inverted: every slot holds a
// COPY of the same cred set — seedSlot / placeIntoEmptySlotLocked skip
// their username dedup in mode "wb" for exactly this reason — and
// connsPerSlot stays the only spreader.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cacggghp/vk-turn-proxy/pkg/wbcreds"
)

var (
	// wbAuthEnabled selects the WB cred path at every fetch site
	// (Proxy.fetchFreshCreds, CredPool.standardFetch). Mirrors
	// cookieAuthEnabled and is checked FIRST so the two modes cannot mix.
	wbAuthEnabled atomic.Bool

	// wbSessionStore / wbCalleeStore hold the parsed session + callee,
	// written by SetWBAuth (the bridge calls it before bootstrap, with
	// the session the extension read from the shared Keychain).
	wbSessionStore atomic.Value // wbcreds.Session
	wbCalleeStore  atomic.Value // string

	// wbAuthFatal latches a 401 from chat.wb.ru: re-login required. Read
	// via Stats.AuthError / wgGetAuthError; cleared by SetWBAuth and by a
	// successful mint.
	wbAuthFatal atomic.Value // string

	// wbMu guards the mint: held across the whole wbCredForSlot body so
	// concurrent fetches serialize (single-flight) and the cache is
	// written exactly once.
	wbMu sync.Mutex

	// wbCached / wbCachedExp is the last successful mint, shared by every
	// slot. Guarded by wbMu.
	wbCached    *TURNCreds
	wbCachedExp time.Time
)

// wbCredsReuseBuffer is how much of a WB cred's life must be left before a
// new initiateCall is worth its missed call. It sits ABOVE the pool's
// credExpiryBuffer (30m): a cached cred handed out with less than that
// would be judged stale by the pool and reminted — the very missed calls
// the cache exists to avoid. WB creds live ~3h, so the steady state is
// one call per ~2h20m of tunnel uptime, plus one per cold pool.
const wbCredsReuseBuffer = 40 * time.Minute

// ErrWBAuthRejected signals chat.wb.ru answered 401: the session cookies
// are no longer valid and the user must re-login. Distinct from a
// transient network error; latched into the WB fatal state so the
// extension stops the tunnel with a readable message instead of spinning
// on a dead session (the WB shape of ErrCookieRejected).
var ErrWBAuthRejected = errors.New("wb session rejected (re-login to chat.wb.ru required)")

// ErrWBCalleeRejected signals chat.wb.ru refused the CALLEE id, not the
// session: WB answers "contact not found" (and the 400/403 callee family)
// with a 401 body as well, so the app must show this as a Callee ID problem —
// the session is fine and a re-login will not help. Kept separate from
// ErrWBAuthRejected so the app never asks for a needless re-login
// (2026-10-23: "contact not found: 151559540", arriving as 401 code 16, was
// reported as an expired session).
var ErrWBCalleeRejected = errors.New("wb callee id rejected (not a contact of this account)")

var (
	wbHostIPsMu sync.RWMutex
	wbHostIPs   = make(map[string][]string) // host (no port) → pre-resolved IPs
)

// SetWBHostIPs replaces the WB host→[]IP pre-resolution map (chat.wb.ru),
// pre-resolved by the main app: the extension has no usable DNS before
// setTunnelNetworkSettings — the same reason SetVKHostIPs exists
// (utls.go). The map feeds pkg/wbcreds' dialer: TCP goes to the IP while
// TLS SNI and the Host header keep the real hostname.
func SetWBHostIPs(m map[string][]string) {
	wbHostIPsMu.Lock()
	defer wbHostIPsMu.Unlock()
	wbHostIPs = make(map[string][]string, len(m))
	for h, ips := range m {
		cp := make([]string, len(ips))
		copy(cp, ips)
		wbHostIPs[h] = cp
	}
}

func wbHostIPsSnapshot() map[string][]string {
	wbHostIPsMu.RLock()
	defer wbHostIPsMu.RUnlock()
	if len(wbHostIPs) == 0 {
		return nil
	}
	cp := make(map[string][]string, len(wbHostIPs))
	for h, ips := range wbHostIPs {
		c := make([]string, len(ips))
		copy(c, ips)
		cp[h] = c
	}
	return cp
}

// wbParseSession validates a session JSON + callee the way every entry
// point wants it: the session complete (Check matches the validation-key
// cookie against the token's sha256 claim — a session without the cookie
// would work ~15 minutes and then 401, so fail it NOW, before it costs a
// missed call), the callee present, and not the session's own user id
// (WB rejects calling yourself with a guaranteed 400).
func wbParseSession(sessionJSON, callee string) (wbcreds.Session, string, error) {
	var s wbcreds.Session
	if err := json.Unmarshal([]byte(sessionJSON), &s); err != nil {
		return wbcreds.Session{}, "", fmt.Errorf("parse WB session: %w", err)
	}
	s.AccessToken = strings.TrimSpace(s.AccessToken)
	s.ValidationKey = strings.TrimSpace(s.ValidationKey)
	s.DeviceID = strings.TrimSpace(s.DeviceID)
	if s.AccessToken == "" {
		return wbcreds.Session{}, "", errors.New("WB session: access_token is empty")
	}
	if err := s.Check(); err != nil {
		return wbcreds.Session{}, "", fmt.Errorf("WB session: %w", err)
	}
	callee = strings.TrimSpace(callee)
	if callee == "" {
		return wbcreds.Session{}, "", errors.New("WB auth: callee id is not set — enter the user id of a SECOND WB account")
	}
	if uid, err := s.UserID(); err == nil && uid != "" && uid == callee {
		return wbcreds.Session{}, "", errors.New("WB auth: the callee id is this account's own id — WB rejects calling yourself; enter a SECOND WB account's id")
	}
	return s, callee, nil
}

// SetWBAuth enables/disables the WB (chat.wb.ru) cred path for this
// process. sessionJSON is {"access_token","validation_key","device_id"}
// as harvested from chat.wb.ru; it travels out-of-band (the shared
// Keychain), never inside the VPN providerConfiguration — the same rule
// the VK cookie follows. A (re)configure clears the fatal latch and the
// mint cache: the app supplied a fresh session, or switched modes.
func SetWBAuth(enabled bool, sessionJSON, callee string) error {
	if !enabled {
		wbAuthEnabled.Store(false)
		wbAuthFatal.Store("")
		wbSessionStore.Store(wbcreds.Session{})
		wbCalleeStore.Store("")
		wbMu.Lock()
		wbCached = nil
		wbCachedExp = time.Time{}
		wbMu.Unlock()
		return nil
	}
	s, callee, err := wbParseSession(sessionJSON, callee)
	if err != nil {
		return err
	}
	wbSessionStore.Store(s)
	wbCalleeStore.Store(callee)
	wbAuthFatal.Store("")
	wbMu.Lock()
	wbCached = nil
	wbCachedExp = time.Time{}
	wbMu.Unlock()
	wbAuthEnabled.Store(true)
	if exp, terr := s.TokenExpiry(); terr == nil {
		log.Printf("wb: auth enabled (token expires %s, callee %s)", exp.Format(time.RFC3339), callee)
	} else {
		log.Printf("wb: auth enabled (token expiry unknown: %v, callee %s)", terr, callee)
	}
	return nil
}

// setWBAuthFatal / clearWBAuthFatal / WBAuthFatalError manage the
// "session is dead" latch — the WB shape of the cookie trio in
// creds_vkcookie.go.
func setWBAuthFatal(msg string) { wbAuthFatal.Store(msg) }

func clearWBAuthFatal() { wbAuthFatal.Store("") }

// WBAuthFatalError returns a non-empty message when chat.wb.ru has
// rejected the session (401) — re-login required.
func WBAuthFatalError() string {
	if v, ok := wbAuthFatal.Load().(string); ok {
		return v
	}
	return ""
}

// AuthFatalError is the fatal-auth error of the ACTIVE mode: the WB latch
// when WB auth is on, the cookie latch otherwise ("" when neither has
// failed). Stats.AuthError and wgGetAuthError surface it to the extension.
func AuthFatalError() string {
	if wbAuthEnabled.Load() {
		return WBAuthFatalError()
	}
	return CookieAuthFatalError()
}

// wbRelayingRelays are WB's TURN relays MEASURED to carry traffic OUTWARD:
// the relay answers the Allocate AND accepts the CreatePermission toward an
// arbitrary external peer. 176.101.92.167:3478 (the address WB puts in
// rtcConfig.iceServers) is the one verified end to end — from a phone with the
// TURN override 176.101.92.167:3478 all 30 connections came up (README.md:69-72)
// and it is the only relay the integration notes allow ("For now, .167 only",
// INTEGRATION.md:58). The field log of 2026-10-28 18:45 shows the other
// addresses WB hands out in the same answer: 176.101.92.168:3478 grants the
// Allocate on the SAME credential and then answers 403 to CreatePermission, so
// the tunnel never carries a packet through it.
var wbRelayingRelays = []string{"176.101.92.167:3478"}

// wbPreferredHost reports whether addr belongs to a relay measured to relay
// outward. The comparison is on the host: WB's relay family uses 3478 either
// way, and an address that arrives as "176.101.92.167" must still match.
func wbPreferredHost(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	for _, p := range wbRelayingRelays {
		ph, _, perr := net.SplitHostPort(p)
		if perr != nil {
			ph = p
		}
		if host == ph {
			return true
		}
	}
	return false
}

// orderRelayingFirst stably partitions a relay list: relays measured to relay
// outward first, everything else after them in the order it arrived. It never
// drops or invents an address, so a credential offered by WB is always tried
// in full — the order only decides which one gets the FIRST attempt.
func orderRelayingFirst(addrs []string) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if wbPreferredHost(a) {
			out = append(out, a)
		}
	}
	for _, a := range addrs {
		if !wbPreferredHost(a) {
			out = append(out, a)
		}
	}
	return out
}

// wbRelayingOnly reduces a relay list to the relays MEASURED to carry traffic
// outward, and to nothing else. WB's answer names a whole family, but only some
// of its members will carry a packet to the tunnel's peer: the others grant the
// Allocate and then answer 403 to the CreatePermission (field log 2026-10-28),
// so dialling them burns a seat and a restart backoff for nothing. A list that
// names none of the measured relays is reduced to that family anyway — it is the
// only one that works, and an empty list would park every connection.
func wbRelayingOnly(addrs []string) []string {
	out := make([]string, 0, len(wbRelayingRelays))
	for _, a := range orderRelayingFirst(addrs) {
		if wbPreferredHost(a) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return append(out, wbRelayingRelays...)
	}
	return dedupeAddrs(out)
}

// wbAddresses is the relay list of a WB mint: every turn: address the answer
// named, deduplicated, with the mint's own Address in front. WB returns its
// relays as ONE iceServer carrying several URLs, so a credential that is
// refused by ONE of them (403 on CreatePermission — the relay knows the
// identity but will not carry it to the tunnel's peer) is still good on the
// others; collapsing the answer to a single address, as this path used to,
// turned such a refusal into "the credential is dead" and the pool threw the
// whole set away (2026-10-28). The list is then reduced to the relays
// measured to carry traffic (wbRelayingOnly): a credential is dialled on
// that family alone.
func wbAddresses(c *wbcreds.Creds) []string {
	out := make([]string, 0, len(c.Addresses)+1)
	seen := make(map[string]bool, len(c.Addresses)+1)
	add := func(a string) {
		if a == "" || seen[a] {
			return
		}
		seen[a] = true
		out = append(out, a)
	}
	add(c.Address)
	for _, a := range c.Addresses {
		add(a)
	}
	if len(out) == 0 {
		// No address at all: report it as empty so the caller's
		// "incomplete TURN credentials" check still fires.
		return nil
	}
	// Only a relay measured to relay outward is worth dialling: every other
	// address WB named is dropped, and an empty answer still gets the family.
	return wbRelayingOnly(out)
}

// WBSeedAddresses builds the relay list for a credential the extension did NOT
// mint itself but received pre-fetched from the main app (seeded_turn): the
// seed's own address, then any extra address the app sent, then WB's relaying
// relay family as a LAST-RESORT candidate — deduplicated, relaying relays
// first.
//
// The appended fallback is what makes the pre-bootstrap path recover: the app
// hands over ONE address (its cache stores a single `address` and the
// probe result carries one), so a credential whose only address refuses the
// permission had nothing else to try — the pool re-dialled the same address
// until the tunnel gave up (field log 2026-10-28: slot 0 kept taking
// 176.101.92.168:3478 and restarting from 2s to 30s). With the fallback the
// same seat moves on to a relay known to relay outward. The seed's own
// address is not treated as a candidate at all: the list is reduced to the
// family measured to carry traffic (wbRelayingOnly), so a seed that names an
// address which only passes the Allocate never gets dialled.
func WBSeedAddresses(address string, extra []string) []string {
	in := make([]string, 0, len(extra)+len(wbRelayingRelays)+1)
	if address != "" {
		in = append(in, address)
	}
	for _, a := range extra {
		if a != "" {
			in = append(in, a)
		}
	}
	in = append(in, wbRelayingRelays...)
	// Whatever the seed names, only the measured relaying family survives.
	return wbRelayingOnly(in)
}

// expandWBSeed reduces a seeded credential's relay list to the relays measured
// to carry traffic: EVERY entry point that takes a seed from the app calls it
// (proxy.NewProxy for the legacy/DTLS/WRAP/WRAP-S/WRAP-A/direct pool,
// NewCredPool for the csqtt one), so one rule covers every transport. A no-op
// outside WB mode — mixing WB's relays into a VK credential would only produce
// 401s — and the reduction is unconditional in WB mode: a seed that arrives
// carrying several addresses, of which only one relays, is narrowed here too
// rather than trusted, because a non-relaying address in the list is exactly
// what turns a working credential into a 403 and a restart backoff.
func expandWBSeed(creds *TURNCreds) {
	if creds == nil || creds.Address == "" || !wbAuthEnabled.Load() {
		return
	}
	in := make([]string, 0, len(creds.Addresses)+1)
	in = append(in, creds.Address)
	in = append(in, creds.Addresses...)
	reduced := wbRelayingOnly(in)
	if len(reduced) > 0 {
		if len(in) != len(reduced) {
			log.Printf("wb: the seeded credential names %v — reduced to the relay family measured to carry traffic: %v",
				in, reduced)
		}
		creds.Addresses = reduced
		creds.Address = reduced[0]
	}
}

// wbCredForSlot is the pool's WB fetch: ONE cached cred set for the whole
// pool. The mutex is held across the whole body — the cold start's
// concurrent fetches serialize here (single-flight) and the losers take
// the winner's cache, so a cold pool costs ONE initiateCall. slot is
// unused (no per-slot relay binding — see candidatesForSlot).
func wbCredForSlot(ctx context.Context, slot int) (*TURNCreds, error) {
	_ = slot
	if !wbAuthEnabled.Load() {
		return nil, errors.New("wb auth is not enabled")
	}
	wbMu.Lock()
	defer wbMu.Unlock()
	if wbCached != nil && time.Until(wbCachedExp) > wbCredsReuseBuffer {
		c := *wbCached
		return &c, nil
	}
	s, _ := wbSessionStore.Load().(wbcreds.Session)
	callee, _ := wbCalleeStore.Load().(string)
	if s.AccessToken == "" || callee == "" {
		return nil, errors.New("wb auth: session or callee not set")
	}
	client := wbcreds.New(s)
	client.HostIPs = wbHostIPsSnapshot()
	creds, err := client.Fetch(ctx, callee)
	if err != nil {
		if wbcreds.IsCalleeError(err) {
			// The session is fine; the callee id is not. DO NOT latch the
			// fatal auth state: that would stop the tunnel with a re-login
			// message the user cannot fix by logging in.
			return nil, fmt.Errorf("%w: %v", ErrWBCalleeRejected, err)
		}
		if wbcreds.IsAuthError(err) {
			setWBAuthFatal(fmt.Sprintf("%v", err))
			return nil, fmt.Errorf("%w: %v", ErrWBAuthRejected, err)
		}
		return nil, fmt.Errorf("wb fetch: %w", err)
	}
	addrs := wbAddresses(creds)
	if creds.Username == "" || creds.Password == "" || len(addrs) == 0 {
		return nil, errors.New("wb api: incomplete TURN credentials (no username/password/turn address)")
	}
	tc := &TURNCreds{
		Username:  creds.Username,
		Password:  creds.Password,
		Address:   addrs[0],
		Addresses: addrs,
	}
	if creds.Expires.IsZero() {
		// No parseable expiry in the username: the cache cannot reason
		// about the cred's remaining life. DO NOT cache it — an
		// unknown-expiry entry would either never hit or hand out stale
		// creds — but it is still usable once.
		log.Printf("wb: minted creds carry no parseable expiry — using once, not caching")
		return tc, nil
	}
	wbCached = tc
	wbCachedExp = creds.Expires
	clearWBAuthFatal()
	log.Printf("wb: minted TURN creds (addresses=%s, expires=%s)", strings.Join(addrs, ", "), creds.Expires.Format(time.RFC3339))
	return tc, nil
}

// WBProbeCreds mints one cred set for the main app's pre-bootstrap probe
// (the seeded TURN). Independent of the pool state — it touches neither
// the cache nor the fatal latch — so the app can try a session BEFORE
// startVPNTunnel and show the answer in the UI. On 401 the error wraps
// ErrWBAuthRejected so the app can offer re-login instead of a retry.
func WBProbeCreds(sessionJSON, callee string) (*TURNCreds, error) {
	s, callee, err := wbParseSession(sessionJSON, callee)
	if err != nil {
		return nil, err
	}
	client := wbcreds.New(s)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	creds, err := client.Fetch(ctx, callee)
	if err != nil {
		if wbcreds.IsCalleeError(err) {
			return nil, fmt.Errorf("%w: %v", ErrWBCalleeRejected, err)
		}
		if wbcreds.IsAuthError(err) {
			return nil, fmt.Errorf("%w: %v", ErrWBAuthRejected, err)
		}
		return nil, err
	}
	addrs := wbAddresses(creds)
	if creds.Username == "" || creds.Password == "" || len(addrs) == 0 {
		return nil, errors.New("wb api: incomplete TURN credentials (no username/password/turn address)")
	}
	return &TURNCreds{
		Username:  creds.Username,
		Password:  creds.Password,
		Address:   addrs[0],
		Addresses: addrs,
	}, nil
}
