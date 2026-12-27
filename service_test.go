package main

// Request handling: each public input must already be reduced mod r, shapes cannot
// wrap, bodies and circuit sizes are bounded, and the server binds loopback by
// default. Every case here was accepted before these checks existed.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// lightProof proves values with the norm circuit and returns the verify_light
// request fields the prover's answer gives.
func lightProof(t *testing.T, values []int64) (hashHex, proofB64, vk string) {
	t.Helper()
	code, resp := call(t, proveHandler, normRequest(t, values, nil))
	if code != http.StatusOK {
		t.Fatalf("prove: %d %v", code, resp)
	}
	return resp["hash_hex"].(string), resp["proof_b64"].(string), store.byCircuit[normCircuitID].vkHash
}

func lightRequest(hashHex, bound string, shape []int, proof, vk string) []byte {
	out, _ := json.Marshal(map[string]any{
		"layer_name": "l", "shape": shape, "bound_sq": bound, "hash_hex": hashHex,
		"proof_b64": proof, "vk_sha256": vk,
	})
	return out
}

func TestVerifyLightAcceptsOnlyCanonicalPublicInputs(t *testing.T) {
	h, proof, vk := lightProof(t, []int64{3, -4, 5})
	hv, _ := new(big.Int).SetString(h, 16)
	plusR := new(big.Int).Add(hv, bn254R).Text(16)
	plus2R := new(big.Int).Add(hv, new(big.Int).Lsh(bn254R, 1)).Text(16)
	boundPlusR := new(big.Int).Add(big.NewInt(1_000_000), bn254R).String()

	code, resp := call(t, verifyLightHandler, lightRequest(h, "1000000", []int{3}, proof, vk))
	if code != http.StatusOK || resp["verified"] != true {
		t.Fatalf("canonical inputs did not verify: %d %v", code, resp)
	}
	code, resp = call(t, verifyLightHandler, lightRequest("0x"+h, "1000000", []int{3}, proof, vk))
	if code != http.StatusOK || resp["verified"] != true {
		t.Fatalf("a 0x prefix is the same canonical hash: %d %v", code, resp)
	}
	for name, req := range map[string][]byte{
		"hash + r":         lightRequest(plusR, "1000000", []int{3}, proof, vk),
		"hash + 2r":        lightRequest(plus2R, "1000000", []int{3}, proof, vk),
		"hash with a sign": lightRequest("+"+h, "1000000", []int{3}, proof, vk),
		"hash with space":  lightRequest(" "+h, "1000000", []int{3}, proof, vk),
		"empty hash":       lightRequest("", "1000000", []int{3}, proof, vk),
		"bound + r":        lightRequest(h, boundPlusR, []int{3}, proof, vk),
		"zero bound":       lightRequest(h, "0", []int{3}, proof, vk),
		"bound with sign":  lightRequest(h, "+1000000", []int{3}, proof, vk),
		"padded bound":     lightRequest(h, "01000000", []int{3}, proof, vk),
	} {
		if code, resp := call(t, verifyLightHandler, req); code != http.StatusBadRequest {
			t.Errorf("%s: got %d %v, want 400", name, code, resp)
		}
	}
}

func TestVerifyLightRefusesShapesThatWrapOrAreNotPositive(t *testing.T) {
	h, proof, vk := lightProof(t, []int64{1, 2, 3, 4})
	for _, shape := range [][]int{
		{1<<62 + 1, 4}, // the product wraps int64 to 4
		{-1, -4},       // two negatives multiply to 4
		{0, 4},
		{},
		{testNormN + 1},
	} {
		if code, resp := call(t, verifyLightHandler, lightRequest(h, "1000000", shape, proof, vk)); code != http.StatusBadRequest {
			t.Errorf("shape %v: got %d %v, want 400", shape, code, resp)
		}
	}
	if code, resp := call(t, verifyLightHandler, lightRequest(h, "1000000", []int{2, 2}, proof, vk)); code != http.StatusOK || resp["verified"] != true {
		t.Fatalf("shape [2 2] holds 4 values and should verify: %d %v", code, resp)
	}
}

func TestVerifyRefusesNonCanonicalBound(t *testing.T) {
	values := []int64{3, -4, 5}
	_, proof, vk := lightProof(t, values)
	boundPlusR := new(big.Int).Add(big.NewInt(1_000_000), bn254R).String()
	code, resp := call(t, verifyHandler, normRequest(t, values, map[string]any{"proof_b64": proof, "vk_sha256": vk}))
	if code != http.StatusOK || resp["verified"] != true {
		t.Fatalf("honest proof did not verify: %d %v", code, resp)
	}
	for _, bound := range []string{boundPlusR, "0", "-1000000", " 1000000"} {
		code, resp := call(t, verifyHandler, normRequest(t, values, map[string]any{"proof_b64": proof, "vk_sha256": vk, "bound_sq": bound}))
		if code != http.StatusBadRequest {
			t.Errorf("bound %q: got %d %v, want 400", bound, code, resp)
		}
	}
}

func TestRequestsRefuseUnknownFieldsAndTrailingJSON(t *testing.T) {
	values := []int64{1}
	if code, _ := call(t, proveHandler, normRequest(t, values, map[string]any{"bound": "5"})); code != http.StatusBadRequest {
		t.Errorf("unknown field: got %d, want 400", code)
	}
	body := append(normRequest(t, values, nil), []byte(` {"layer_name":"x"}`)...)
	if code, _ := call(t, proveHandler, body); code != http.StatusBadRequest {
		t.Errorf("trailing JSON value: got %d, want 400", code)
	}
}

func TestDecodeHexIsStrict(t *testing.T) {
	for _, s := range []string{"abc", "+0ab", " 0a", "0x", "", "zz", "0a 0b"} {
		if _, err := decodeHex(s); err == nil {
			t.Errorf("decodeHex(%q) accepted", s)
		}
	}
	if b, err := decodeHex("0x0a0B"); err != nil || !bytes.Equal(b, []byte{0x0a, 0x0b}) {
		t.Fatalf("decodeHex(0x0a0B) = %x, %v", b, err)
	}
}

func TestElgamalAggregateRefusesWeightsWhoseSumWrapsInt64(t *testing.T) {
	sk := mustKeygen(t)
	cts, _, err := elgamalEncrypt(mulBase(sk), []int64{1})
	if err != nil {
		t.Fatal(err)
	}
	clients := [][]elgamalCiphertext{cts, cts, cts, cts}
	// 4 · 2^62 + 5 wraps int64 to 5, inside the circuit's weight limit.
	if _, err := elgamalAggregate(clients, []int64{1 << 62, 1 << 62, 1 << 62, 1<<62 + 5}); err == nil {
		t.Fatal("weights whose sum wraps int64 were aggregated")
	}
	if _, err := elgamalAggregate(clients, []int64{1, 2, 3, 4}); err != nil {
		t.Fatalf("small weights refused: %v", err)
	}
}

func TestElgamalInfoRefusesCircuitSizesOutsideOneChunk(t *testing.T) {
	for _, n := range []int{0, -1, maxElgamalChunk + 1, 1 << 30} {
		rec := httptest.NewRecorder()
		elgamalInfoHandler(rec, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/elgamal/info?n=%d", n), nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("n=%d: got %d, want 400", n, rec.Code)
		}
	}
}

func TestServerCapsBodiesAndSetsTimeouts(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/prove", proveHandler)
	srv := newServer("127.0.0.1:0", mux, 64)
	if srv.ReadHeaderTimeout == 0 || srv.ReadTimeout == 0 || srv.IdleTimeout == 0 {
		t.Fatalf("server has no read or idle timeout: %+v", srv)
	}
	if srv.ReadHeaderTimeout > time.Minute {
		t.Fatalf("header timeout %s is too long", srv.ReadHeaderTimeout)
	}
	rec := httptest.NewRecorder()
	big := normRequest(t, make([]int64, testNormN), nil) // > 64 bytes
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/prove", bytes.NewReader(big)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "too large") {
		t.Fatalf("oversized body: got %d %s", rec.Code, rec.Body.String())
	}
}

func TestServeBindsLoopbackByDefault(t *testing.T) {
	t.Setenv("ZKP_SERVICE_HOST", "")
	t.Setenv("ZKP_SERVICE_PORT", "")
	keysDir, _ := runTestSetup(t)
	done := make(chan error, 1)
	// An address already bound by another listener makes serve return at once,
	// and its error names the address it tried.
	ln := httptest.NewUnstartedServer(http.NotFoundHandler())
	ln.Start()
	defer ln.Close()
	port := ln.Listener.Addr().String()[strings.LastIndex(ln.Listener.Addr().String(), ":")+1:]
	go func() { done <- runServe([]string{"--role", "verifier", "--keys-dir", keysDir, "--port", port}) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "127.0.0.1:"+port) {
			t.Fatalf("serve did not try 127.0.0.1:%s: %v", port, err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("serve did not return")
	}
}
