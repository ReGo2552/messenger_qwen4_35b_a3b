// Package invite implements the self-contained invite string used to add
// contacts.
//
// Format: "p2pchat1:" followed by base64url (no padding) of a JSON object:
//
//	{
//	  "v": 1,
//	  "peer_id": "<hex PeerID>",
//	  "addr": "host:port",
//	  "ed25519_pub": "<base64>",
//	  "x25519_pub": "<base64>",
//	  "sig": "<base64>"
//	}
//
// The signature is Ed25519.Sign over the canonical payload (see
// canonicalPayload), covering peer_id, addr and both public keys. Import
// always verifies the signature and the PeerID binding, so a forged or
// tampered invite is rejected.
package invite

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"p2pchat/internal/identity"
)

const (
	// Prefix marks p2pchat invite strings.
	Prefix = "p2pchat1:"
	// Version is the invite format version.
	Version = 1
)

var (
	// ErrInvalidInvite is returned for any malformed or untrusted invite.
	ErrInvalidInvite = errors.New("invalid invite")
)

// Invite is a parsed, signature-verified invite.
type Invite struct {
	PeerID     string
	Addr       string
	Ed25519Pub []byte
	X25519Pub  []byte
	Sig        []byte
}

type wireInvite struct {
	Version    int    `json:"v"`
	PeerID     string `json:"peer_id"`
	Addr       string `json:"addr"`
	Ed25519Pub string `json:"ed25519_pub"`
	X25519Pub  string `json:"x25519_pub"`
	Sig        string `json:"sig"`
}

// Generate builds an invite string for the given identity and address.
func Generate(id *identity.Identity, addr string) (string, error) {
	if id == nil {
		return "", errors.New("nil identity")
	}
	if err := ValidateAddr(addr); err != nil {
		return "", err
	}
	edPub := id.Ed25519Public()
	xPub := id.X25519Public()
	peerID := id.PeerID()

	canonical := canonicalPayload(peerID, addr, edPub, xPub)
	sig := ed25519.Sign(id.Ed25519Private(), canonical)

	w := wireInvite{
		Version:    Version,
		PeerID:     peerID,
		Addr:       addr,
		Ed25519Pub: base64.StdEncoding.EncodeToString(edPub),
		X25519Pub:  base64.StdEncoding.EncodeToString(xPub),
		Sig:        base64.StdEncoding.EncodeToString(sig),
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return "", fmt.Errorf("marshal invite: %w", err)
	}
	return Prefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// Parse decodes an invite string and fully validates it: JSON shape,
// version, address, key sizes, PeerID binding (PeerID must equal
// SHA-256 of the Ed25519 public key) and the Ed25519 signature.
func Parse(s string) (*Invite, error) {
	if !strings.HasPrefix(s, Prefix) {
		return nil, fmt.Errorf("%w: missing prefix %q", ErrInvalidInvite, Prefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(s[len(Prefix):])
	if err != nil {
		return nil, fmt.Errorf("%w: payload is not valid base64url: %v", ErrInvalidInvite, err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var w wireInvite
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("%w: payload is not valid invite JSON: %v", ErrInvalidInvite, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data after invite JSON", ErrInvalidInvite)
	}
	if w.Version != Version {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidInvite, w.Version)
	}
	if err := ValidateAddr(w.Addr); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInvite, err)
	}
	edPub, err := base64.StdEncoding.DecodeString(w.Ed25519Pub)
	if err != nil {
		return nil, fmt.Errorf("%w: ed25519_pub is not valid base64", ErrInvalidInvite)
	}
	if len(edPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: ed25519_pub must be %d bytes, got %d", ErrInvalidInvite, ed25519.PublicKeySize, len(edPub))
	}
	xPub, err := base64.StdEncoding.DecodeString(w.X25519Pub)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519_pub is not valid base64", ErrInvalidInvite)
	}
	if len(xPub) != identity.X25519KeySize {
		return nil, fmt.Errorf("%w: x25519_pub must be %d bytes, got %d", ErrInvalidInvite, identity.X25519KeySize, len(xPub))
	}
	sig, err := base64.StdEncoding.DecodeString(w.Sig)
	if err != nil {
		return nil, fmt.Errorf("%w: sig is not valid base64", ErrInvalidInvite)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: sig must be %d bytes, got %d", ErrInvalidInvite, ed25519.SignatureSize, len(sig))
	}

	// PeerID must be the fingerprint of the embedded Ed25519 public key.
	if want := identity.PeerIDFromEd25519(ed25519.PublicKey(edPub)); want != w.PeerID {
		return nil, fmt.Errorf("%w: peer_id does not match ed25519_pub", ErrInvalidInvite)
	}

	canonical := canonicalPayload(w.PeerID, w.Addr, edPub, xPub)
	if !ed25519.Verify(ed25519.PublicKey(edPub), canonical, sig) {
		return nil, fmt.Errorf("%w: signature verification failed", ErrInvalidInvite)
	}

	return &Invite{
		PeerID:     w.PeerID,
		Addr:       w.Addr,
		Ed25519Pub: edPub,
		X25519Pub:  xPub,
		Sig:        sig,
	}, nil
}

// ValidateAddr checks that addr is a usable host:port address.
func ValidateAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: %v", addr, err)
	}
	if host == "" {
		return fmt.Errorf("invalid address %q: empty host", addr)
	}
	if strings.ContainsAny(host, " \t\n") {
		return fmt.Errorf("invalid address %q: host contains whitespace", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid address %q: port out of range", addr)
	}
	return nil
}

// canonicalPayload is the deterministic byte layout signed inside an
// invite: version(1) || u16be(len) || peer_id || u16be(len) || addr ||
// ed25519_pub || x25519_pub.
func canonicalPayload(peerID, addr string, edPub, xPub []byte) []byte {
	buf := make([]byte, 0, 1+2+len(peerID)+2+len(addr)+len(edPub)+len(xPub))
	buf = append(buf, Version)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(peerID)))
	buf = append(buf, l[:]...)
	buf = append(buf, peerID...)
	binary.BigEndian.PutUint16(l[:], uint16(len(addr)))
	buf = append(buf, l[:]...)
	buf = append(buf, addr...)
	buf = append(buf, edPub...)
	buf = append(buf, xPub...)
	return buf
}
