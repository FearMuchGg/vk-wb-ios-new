package proxy

// The WB relay family (field log 2026-10-28 18:45). WB's answer names several
// relays and NOT every member of the family carries traffic outward:
// 176.101.92.168:3478 grants the Allocate on a perfectly good credential and
// then answers 403 to the CreatePermission toward the tunnel's peer, while
// 176.101.92.167:3478 relays. A credential is dialled address by address, so a
// list that still carries a non-relaying address only buys a 403 and a restart
// backoff. The pool therefore dials the MEASURED relaying family and nothing
// else: wbAddresses and WBSeedAddresses both reduce their answer to it. These
// tests pin that rule, and the ordering helper it is built on.

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/cacggghp/vk-turn-proxy/pkg/wbcreds"
)

func TestOrderRelayingFirstLeadsWithTheMeasuredRelayAndKeepsTheRest(t *testing.T) {
	in := []string{"176.101.92.168:3478", "176.101.92.169:3478", "176.101.92.167:3478"}
	want := []string{"176.101.92.167:3478", "176.101.92.168:3478", "176.101.92.169:3478"}
	if got := orderRelayingFirst(in); !reflect.DeepEqual(got, want) {
		t.Errorf("orderRelayingFirst(%v) = %v, want %v", in, got, want)
	}
	if in[0] != "176.101.92.168:3478" {
		t.Errorf("orderRelayingFirst reordered its input in place: %v", in)
	}
}

func TestOrderRelayingFirstInventsNothing(t *testing.T) {
	in := []string{"203.0.113.9:3478", "203.0.113.10:3478"}
	if got := orderRelayingFirst(in); !reflect.DeepEqual(got, in) {
		t.Errorf("orderRelayingFirst(%v) = %v, want the same list in the same order — a relay is never added by the ordering", in, got)
	}
}

func TestWBAddressesReducesToTheRelayingRelay(t *testing.T) {
	c := &wbcreds.Creds{
		Address:   "176.101.92.168:3478",
		Addresses: []string{"176.101.92.168:3478", "176.101.92.167:3478", "176.101.92.169:3478", ""},
	}
	want := []string{"176.101.92.167:3478"}
	if got := wbAddresses(c); !reflect.DeepEqual(got, want) {
		t.Errorf("wbAddresses() = %v, want %v — only a relay measured to carry traffic may be dialled", got, want)
	}
	// A WB family with no measured relay is still reduced to the family: it is
	// the only one that works, and an empty answer would park every connection.
	onlyRefused := &wbcreds.Creds{Address: "176.101.92.168:3478", Addresses: []string{"176.101.92.168:3478"}}
	if got := wbAddresses(onlyRefused); !reflect.DeepEqual(got, want) {
		t.Errorf("wbAddresses(no measured relay) = %v, want %v", got, want)
	}
	if got := wbAddresses(&wbcreds.Creds{}); got != nil {
		t.Errorf("wbAddresses() with no address = %v, want nil so the caller's incomplete-credentials check still fires", got)
	}
}

func TestWBSeedAddressesReducesToTheRelayingRelay(t *testing.T) {
	// The app seeds ONE address — exactly the field case: the credential is
	// good, that address is not, and without a second candidate the pool
	// re-dials it until the tunnel gives up.
	got := WBSeedAddresses("176.101.92.168:3478", nil)
	want := []string{"176.101.92.167:3478"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("WBSeedAddresses(one address) = %v, want %v — only a relay measured to carry traffic may be dialled", got, want)
	}

	// An app that already knows the family: only the measured relay survives.
	got = WBSeedAddresses("176.101.92.169:3478", []string{"176.101.92.168:3478", "176.101.92.167:3478"})
	want = []string{"176.101.92.167:3478"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("WBSeedAddresses(family) = %v, want %v", got, want)
	}

	// The relaying relay is not duplicated when the seed already names it.
	got = WBSeedAddresses("176.101.92.167:3478", []string{"176.101.92.167:3478"})
	want = []string{"176.101.92.167:3478"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("WBSeedAddresses(already relaying) = %v, want %v", got, want)
	}
}

func TestExpandWBSeedReducesTheSeedOnlyInWBMode(t *testing.T) {
	was := wbAuthEnabled.Load()
	defer wbAuthEnabled.Store(was)

	// VK / cookie mode: the seed is left alone. A WB relay under a VK
	// credential is a guaranteed 401, so the family must not be mixed in.
	wbAuthEnabled.Store(false)
	vk := &TURNCreds{Username: "u", Password: "p", Address: "203.0.113.9:3478", Addresses: []string{"203.0.113.9:3478"}}
	expandWBSeed(vk)
	if !reflect.DeepEqual(vk.Addresses, []string{"203.0.113.9:3478"}) {
		t.Errorf("expandWBSeed() in VK mode = %v, want the seed untouched", vk.Addresses)
	}

	// WB mode, a single non-relaying address — the field case: the credential
	// is good, that address is not, and without the reduction the pool
	// re-dials it until the tunnel gives up.
	wbAuthEnabled.Store(true)
	seed := &TURNCreds{Username: "1793213153:151559540", Password: "p",
		Address: "176.101.92.168:3478", Addresses: []string{"176.101.92.168:3478"}}
	expandWBSeed(seed)
	want := []string{"176.101.92.167:3478"}
	if !reflect.DeepEqual(seed.Addresses, want) || seed.Address != want[0] {
		t.Errorf("expandWBSeed() in WB mode = %v (address %q), want %v (address %q)",
			seed.Addresses, seed.Address, want, want[0])
	}

	// A seed that already carries several addresses is narrowed too: an
	// address in the list that does not relay is what buys the 403.
	wide := &TURNCreds{Username: "1793213153:151559540", Password: "p",
		Address:   "176.101.92.169:3478",
		Addresses: []string{"176.101.92.169:3478", "176.101.92.168:3478", "176.101.92.167:3478"}}
	expandWBSeed(wide)
	if !reflect.DeepEqual(wide.Addresses, want) || wide.Address != want[0] {
		t.Errorf("expandWBSeed(multi-address seed) = %v (address %q), want %v (address %q)",
			wide.Addresses, wide.Address, want, want[0])
	}

	// Idempotent: a seed already reduced is left as it is.
	expandWBSeed(seed)
	if !reflect.DeepEqual(seed.Addresses, want) {
		t.Errorf("expandWBSeed() is not idempotent: %v", seed.Addresses)
	}
}

func TestThePermissionRefusalIsTheRelayRefusingThePeerNotTheCredential(t *testing.T) {
	// The exact shape from the field log: the Allocate was granted, the
	// permission toward the peer was answered 403.
	refusal := fmt.Errorf("turn create permission: %w",
		errors.New("CreatePermission error response (error 403: )"))
	if !isPermissionRefusal(refusal) {
		t.Fatal("isPermissionRefusal() = false for the field log's permission 403")
	}
	if isAuthError(refusal) {
		t.Error("isAuthError() = true for a 403 at the permission: the credential authenticated on that very relay, invalidating it burns a good credential and re-mints the same relay")
	}
	if !permissionStageFailure(refusal) {
		t.Error("permissionStageFailure() = false for pion's own CreatePermission wording")
	}

	// A 403 at the ALLOCATE is the credential being refused, and stays an
	// auth verdict.
	alloc := errors.New("TURN allocate: Allocate error response (error 403: Forbidden IP)")
	if isPermissionRefusal(alloc) {
		t.Error("isPermissionRefusal() = true for a 403 at the Allocate — that one IS the credential")
	}
	if !isAuthError(alloc) {
		t.Error("isAuthError() = false for a 403 at the Allocate")
	}

	// A 401 at the permission is still the credential (WB expiry).
	expired := fmt.Errorf("turn create permission: %w",
		errors.New("CreatePermission error response (error 401: Unauthorized)"))
	if !isAuthError(expired) {
		t.Error("isAuthError() = false for a 401 at the permission — an expired session must invalidate the credential")
	}
	if isPermissionRefusal(expired) {
		t.Error("isPermissionRefusal() = true for a 401: only a 403 is the relay refusing the peer")
	}

	// The stale 5-tuple answer (outofreach.go) is a different verdict and must
	// not be read as a refusal.
	stale := fmt.Errorf("turn create permission: %w",
		errors.New("CreatePermission error response (error 400: Bad Request)"))
	if isPermissionRefusal(stale) {
		t.Error("isPermissionRefusal() = true for a 400 — that is the stale-5-tuple path, not a relay refusing the peer")
	}
}
