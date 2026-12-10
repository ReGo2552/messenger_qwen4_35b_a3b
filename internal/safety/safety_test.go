package safety

import (
	"regexp"
	"testing"

	"p2pchat/internal/identity"
)

func testKeys(t *testing.T) identity.PublicKeys {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	return id.PublicKeys()
}

var numberFormat = regexp.MustCompile(`^\d{5}( \d{5}){6}$`)

func TestNumberSymmetric(t *testing.T) {
	a := testKeys(t)
	b := testKeys(t)

	ab, err := Number(a, b)
	if err != nil {
		t.Fatalf("Number(a, b): %v", err)
	}
	ba, err := Number(b, a)
	if err != nil {
		t.Fatalf("Number(b, a): %v", err)
	}
	if ab != ba {
		t.Errorf("Safety Number not symmetric: %q != %q", ab, ba)
	}
}

func TestNumberDeterministic(t *testing.T) {
	a := testKeys(t)
	b := testKeys(t)

	first, err := Number(a, b)
	if err != nil {
		t.Fatalf("Number: %v", err)
	}
	second, err := Number(a, b)
	if err != nil {
		t.Fatalf("Number: %v", err)
	}
	if first != second {
		t.Errorf("Safety Number not deterministic: %q != %q", first, second)
	}
}

func TestNumberFormat(t *testing.T) {
	a := testKeys(t)
	b := testKeys(t)

	n, err := Number(a, b)
	if err != nil {
		t.Fatalf("Number: %v", err)
	}
	if !numberFormat.MatchString(n) {
		t.Errorf("Safety Number %q does not match 7 groups of 5 digits", n)
	}
}

func TestNumberDifferentPeersDiffer(t *testing.T) {
	a := testKeys(t)
	b := testKeys(t)
	c := testKeys(t)

	ab, err := Number(a, b)
	if err != nil {
		t.Fatalf("Number: %v", err)
	}
	ac, err := Number(a, c)
	if err != nil {
		t.Fatalf("Number: %v", err)
	}
	if ab == ac {
		t.Fatal("different peers produced the same Safety Number")
	}
}

func TestNumberRejectsInvalidKeys(t *testing.T) {
	good := testKeys(t)

	cases := map[string]identity.PublicKeys{
		"short ed25519": {Ed25519: make([]byte, 31), X25519: make([]byte, 32)},
		"short x25519":  {Ed25519: make([]byte, 32), X25519: make([]byte, 16)},
		"nil keys":      {},
	}
	for name, keys := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Number(keys, good); err == nil {
				t.Error("invalid local keys accepted")
			}
			if _, err := Number(good, keys); err == nil {
				t.Error("invalid remote keys accepted")
			}
		})
	}
}

func TestNumberRejectsDuplicateKeys(t *testing.T) {
	same := make([]byte, 32)
	for i := range same {
		same[i] = byte(i)
	}
	dup := identity.PublicKeys{Ed25519: same, X25519: same}
	other := testKeys(t)

	if _, err := Number(dup, other); err == nil {
		t.Error("duplicate keys inside one party accepted")
	}
}
