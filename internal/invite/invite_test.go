package invite

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"p2pchat/internal/identity"
)

func testIdentity(t *testing.T) *identity.Identity {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	return id
}

// reencode decodes a valid invite string, applies mutate to its JSON fields
// and re-encodes it, so tests can simulate tampering.
func reencode(t *testing.T, s string, mutate func(map[string]any)) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, Prefix))
	if err != nil {
		t.Fatalf("decode invite: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal invite: %v", err)
	}
	mutate(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal invite: %v", err)
	}
	return Prefix + base64.RawURLEncoding.EncodeToString(out)
}

func TestGenerateParseRoundTrip(t *testing.T) {
	id := testIdentity(t)
	const addr = "192.168.1.10:8472"

	s, err := Generate(id, addr)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.HasPrefix(s, Prefix) {
		t.Fatalf("invite %q missing prefix %q", s, Prefix)
	}

	parsed, err := Parse(s)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if parsed.PeerID != id.PeerID() {
		t.Errorf("PeerID = %s, want %s", parsed.PeerID, id.PeerID())
	}
	if parsed.Addr != addr {
		t.Errorf("Addr = %s, want %s", parsed.Addr, addr)
	}
	if string(parsed.Ed25519Pub) != string(id.Ed25519Public()) {
		t.Error("ed25519_pub mismatch")
	}
	if string(parsed.X25519Pub) != string(id.X25519Public()) {
		t.Error("x25519_pub mismatch")
	}
	if len(parsed.Sig) != 64 {
		t.Errorf("sig length = %d, want 64", len(parsed.Sig))
	}
}

func TestGenerateDifferentIdentitiesProduceDifferentInvites(t *testing.T) {
	a := testIdentity(t)
	b := testIdentity(t)
	sa, err := Generate(a, "10.0.0.1:1000")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	sb, err := Generate(b, "10.0.0.1:1000")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if sa == sb {
		t.Fatal("different identities produced the same invite")
	}
}

func TestParseRejectsTamperedFields(t *testing.T) {
	id := testIdentity(t)
	valid, err := Generate(id, "10.0.0.1:1000")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "signature byte flipped",
			mutate: func(m map[string]any) {
				sig, _ := base64.StdEncoding.DecodeString(m["sig"].(string))
				sig[0] ^= 0x01
				m["sig"] = base64.StdEncoding.EncodeToString(sig)
			},
		},
		{
			name: "addr replaced",
			mutate: func(m map[string]any) {
				m["addr"] = "10.9.9.9:9999"
			},
		},
		{
			name: "peer_id replaced",
			mutate: func(m map[string]any) {
				m["peer_id"] = strings.Repeat("ab", 32)
			},
		},
		{
			name: "ed25519_pub replaced",
			mutate: func(m map[string]any) {
				m["ed25519_pub"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
			},
		},
		{
			name: "x25519_pub replaced",
			mutate: func(m map[string]any) {
				m["x25519_pub"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
			},
		},
		{
			name: "version bumped",
			mutate: func(m map[string]any) {
				m["v"] = float64(Version + 1)
			},
		},
		{
			name: "unknown field added",
			mutate: func(m map[string]any) {
				m["extra"] = "sneaky"
			},
		},
		{
			name: "required field removed",
			mutate: func(m map[string]any) {
				delete(m, "addr")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := reencode(t, valid, tc.mutate)
			if _, err := Parse(tampered); err == nil {
				t.Fatal("tampered invite accepted")
			}
		})
	}
}

func TestParseRejectsMalformedInput(t *testing.T) {
	id := testIdentity(t)
	valid, err := Generate(id, "10.0.0.1:1000")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	cases := map[string]string{
		"empty":             "",
		"wrong prefix":      "p2pchat2:" + strings.TrimPrefix(valid, Prefix),
		"prefix only":       Prefix,
		"not base64":        Prefix + "!!!not base64!!!",
		"not json":          Prefix + base64.RawURLEncoding.EncodeToString([]byte("not json at all")),
		"json array":        Prefix + base64.RawURLEncoding.EncodeToString([]byte(`[1,2,3]`)),
		"empty object":      Prefix + base64.RawURLEncoding.EncodeToString([]byte(`{}`)),
		"garbage suffix":    valid + "trailing",
		"missing payload b": Prefix + base64.RawURLEncoding.EncodeToString([]byte(`{"v":1}`)),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(input); err == nil {
				t.Fatalf("Parse(%q) accepted malformed input", input)
			}
		})
	}
}

func TestValidateAddr(t *testing.T) {
	valid := []string{
		"127.0.0.1:8472",
		"192.168.1.10:1",
		"example.com:65535",
		"[::1]:80",
		"localhost:8080",
	}
	for _, addr := range valid {
		if err := ValidateAddr(addr); err != nil {
			t.Errorf("ValidateAddr(%q) = %v, want nil", addr, err)
		}
	}

	invalid := []string{
		"",
		"host",
		"host:0",
		"host:65536",
		"host:-1",
		"host:abc",
		":80",
		"a b:80",
		"1.2.3.4:80:90",
	}
	for _, addr := range invalid {
		if err := ValidateAddr(addr); err == nil {
			t.Errorf("ValidateAddr(%q) = nil, want error", addr)
		}
	}
}

func TestGenerateRejectsBadAddr(t *testing.T) {
	id := testIdentity(t)
	if _, err := Generate(id, "not-an-address"); err == nil {
		t.Fatal("Generate with bad addr accepted")
	}
}
