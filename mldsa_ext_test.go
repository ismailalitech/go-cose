package cose

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// External ML-DSA-65 known-answer vectors.
//
// testdata/mldsa65-external holds tagged COSE_Sign1 tokens (alg -49, protected
// kid and content type, EAT payload) and the matching public COSE_Key (kty AKP,
// alg -49, kid, pub) as produced by an independent embedded ML-DSA-65 / COSE
// implementation (Apache-2.0). The keys are derived from published test seeds;
// only public keys are included. ML-DSA signatures are hedged, so the tokens
// are verify-only vectors.
var mldsaExternalVectors = []string{
	"pq-eat",
	"rw612-tfm-eat",
	"zynqmp-devhuk-eat",
}

func loadMLDSAExternal(t *testing.T, name string) (*Key, []byte) {
	t.Helper()
	dir := filepath.Join("testdata", "mldsa65-external")
	kb, err := os.ReadFile(filepath.Join(dir, name+".pub.cosekey"))
	if err != nil {
		t.Fatal(err)
	}
	var key Key
	if err := key.UnmarshalCBOR(kb); err != nil {
		t.Fatalf("Key.UnmarshalCBOR(%s) error = %v", name, err)
	}
	tok, err := os.ReadFile(filepath.Join(dir, name+".sign1.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	return &key, tok
}

func decodeSign1(t *testing.T, tok []byte) *Sign1Message {
	t.Helper()
	var m Sign1Message
	if err := m.UnmarshalCBOR(tok); err != nil {
		t.Fatalf("Sign1Message.UnmarshalCBOR() error = %v", err)
	}
	return &m
}

func mustVerifierFromKey(t *testing.T, k *Key) Verifier {
	t.Helper()
	v, err := k.Verifier()
	if err != nil {
		t.Fatalf("Key.Verifier() error = %v", err)
	}
	return v
}

func TestMLDSA65_ExternalVectors_Verify(t *testing.T) {
	for _, name := range mldsaExternalVectors {
		t.Run(name, func(t *testing.T) {
			key, tok := loadMLDSAExternal(t, name)
			if key.Type != KeyTypeAKP || key.Algorithm != AlgorithmMLDSA65 {
				t.Fatalf("key kty/alg = %v/%v, want AKP/ML-DSA-65", key.Type, key.Algorithm)
			}
			pub, err := key.PublicKey()
			if err != nil {
				t.Fatalf("Key.PublicKey() error = %v", err)
			}
			mpub, ok := pub.(*mldsa.PublicKey)
			if !ok || mpub.Parameters() != mldsa.MLDSA65() {
				t.Fatalf("Key.PublicKey() = %T, want *mldsa.PublicKey (ML-DSA-65)", pub)
			}

			if tok[0] != 0xd2 {
				t.Fatalf("token is not a tagged COSE_Sign1")
			}
			m := decodeSign1(t, tok)
			alg, err := m.Headers.Protected.Algorithm()
			if err != nil || alg != AlgorithmMLDSA65 {
				t.Fatalf("protected alg = %v (err %v), want ML-DSA-65", alg, err)
			}
			if len(m.Signature) != mldsa.MLDSA65SignatureSize {
				t.Fatalf("signature size = %d, want %d", len(m.Signature), mldsa.MLDSA65SignatureSize)
			}

			// Path 1: Key.Verifier (COSE_Key AKP -> verifier).
			if err := m.Verify(nil, mustVerifierFromKey(t, key)); err != nil {
				t.Fatalf("Verify(Key.Verifier) error = %v", err)
			}
			// Path 2: alg taken from the protected header, as many relying
			// parties do: NewVerifier(alg, pub).
			v, err := NewVerifier(alg, pub)
			if err != nil {
				t.Fatalf("NewVerifier() error = %v", err)
			}
			if err := m.Verify(nil, v); err != nil {
				t.Fatalf("Verify(NewVerifier) error = %v", err)
			}
			// Untagged re-encoding still verifies.
			enc, err := (*UntaggedSign1Message)(m).MarshalCBOR()
			if err != nil {
				t.Fatalf("UntaggedSign1Message.MarshalCBOR() error = %v", err)
			}
			var um UntaggedSign1Message
			if err := um.UnmarshalCBOR(enc); err != nil {
				t.Fatalf("UntaggedSign1Message.UnmarshalCBOR() error = %v", err)
			}
			if err := um.Verify(nil, v); err != nil {
				t.Fatalf("untagged Verify() error = %v", err)
			}
			// Public COSE_Key round trip keeps the key usable.
			kb, err := key.MarshalCBOR()
			if err != nil {
				t.Fatalf("Key.MarshalCBOR() error = %v", err)
			}
			var key2 Key
			if err := key2.UnmarshalCBOR(kb); err != nil {
				t.Fatalf("Key round trip error = %v", err)
			}
			if err := m.Verify(nil, mustVerifierFromKey(t, &key2)); err != nil {
				t.Fatalf("Verify(round-tripped key) error = %v", err)
			}
		})
	}
}

func TestMLDSA65_ExternalVectors_SignatureTamper(t *testing.T) {
	for _, name := range mldsaExternalVectors {
		t.Run(name, func(t *testing.T) {
			key, tok := loadMLDSAExternal(t, name)
			v := mustVerifierFromKey(t, key)
			orig := decodeSign1(t, tok).Signature

			// Single-bit flips across the signature, including every byte of
			// the tail (hint encoding, omega+k = 61 bytes for ML-DSA-65).
			var positions []int
			for i := 0; i < len(orig)-64; i += 61 {
				positions = append(positions, i)
			}
			for i := len(orig) - 64; i < len(orig); i++ {
				positions = append(positions, i)
			}
			for _, pos := range positions {
				for _, bit := range []byte{0x01, 0x80} {
					m := decodeSign1(t, tok)
					m.Signature = bytes.Clone(orig)
					m.Signature[pos] ^= bit
					if err := m.Verify(nil, v); !errors.Is(err, ErrVerification) {
						t.Fatalf("flip byte %d bit %#x: Verify() error = %v, want ErrVerification", pos, bit, err)
					}
				}
			}

			sizes := map[string][]byte{
				"empty":     {},
				"len-1":     orig[:len(orig)-1],
				"half":      orig[:len(orig)/2],
				"len+1":     append(bytes.Clone(orig), 0),
				"ML-DSA-44": orig[:mldsa.MLDSA44SignatureSize],
				"ML-DSA-87": append(bytes.Clone(orig), make([]byte, mldsa.MLDSA87SignatureSize-len(orig))...),
			}
			for label, sig := range sizes {
				m := decodeSign1(t, tok)
				m.Signature = sig
				if err := m.Verify(nil, v); err == nil {
					t.Fatalf("%s signature: Verify() succeeded, want error", label)
				}
			}
		})
	}
}

func TestMLDSA65_ExternalVectors_PayloadAndHeaderTamper(t *testing.T) {
	key, tok := loadMLDSAExternal(t, "pq-eat")
	v := mustVerifierFromKey(t, key)

	m := decodeSign1(t, tok)
	m.Payload = bytes.Clone(m.Payload)
	m.Payload[len(m.Payload)/2] ^= 0x01
	if err := m.Verify(nil, v); !errors.Is(err, ErrVerification) {
		t.Fatalf("payload flip: Verify() error = %v, want ErrVerification", err)
	}

	m = decodeSign1(t, tok)
	if err := m.Verify([]byte("external aad"), v); !errors.Is(err, ErrVerification) {
		t.Fatalf("external aad: Verify() error = %v, want ErrVerification", err)
	}

	// Protected header changed (kid removed) while alg is kept.
	m = decodeSign1(t, tok)
	delete(m.Headers.Protected, HeaderLabelKeyID)
	m.Headers.RawProtected = nil
	if err := m.Verify(nil, v); !errors.Is(err, ErrVerification) {
		t.Fatalf("protected header change: Verify() error = %v, want ErrVerification", err)
	}
}

// The verifier is pinned to ML-DSA-65 by its key; any other alg in the
// protected header must be refused before or at signature verification.
func TestMLDSA65_ExternalVectors_AlgorithmSubstitution(t *testing.T) {
	key, tok := loadMLDSAExternal(t, "pq-eat")
	v := mustVerifierFromKey(t, key)
	pub, _ := key.PublicKey()

	for _, alg := range []Algorithm{
		AlgorithmMLDSA44, AlgorithmMLDSA87, AlgorithmES256, AlgorithmEdDSA, AlgorithmPS256,
	} {
		t.Run(alg.String(), func(t *testing.T) {
			m := decodeSign1(t, tok)
			m.Headers.Protected[HeaderLabelAlgorithm] = alg
			m.Headers.RawProtected = nil
			if err := m.Verify(nil, v); !errors.Is(err, ErrAlgorithmMismatch) {
				t.Fatalf("pinned verifier: Verify() error = %v, want ErrAlgorithmMismatch", err)
			}
			// Relying party that trusts the header alg: the ML-DSA-65 key must
			// not be accepted for any other algorithm.
			if _, err := NewVerifier(alg, pub); err == nil {
				t.Fatalf("NewVerifier(%v, ML-DSA-65 key) succeeded, want error", alg)
			}
		})
	}

	t.Run("alg removed", func(t *testing.T) {
		m := decodeSign1(t, tok)
		delete(m.Headers.Protected, HeaderLabelAlgorithm)
		m.Headers.RawProtected = nil
		if err := m.Verify(nil, v); err == nil {
			t.Fatalf("Verify() without alg succeeded, want error")
		}
	})

	t.Run("alg moved to unprotected", func(t *testing.T) {
		m := decodeSign1(t, tok)
		delete(m.Headers.Protected, HeaderLabelAlgorithm)
		m.Headers.RawProtected = nil
		m.Headers.Unprotected[HeaderLabelAlgorithm] = AlgorithmMLDSA65
		if err := m.Verify(nil, v); err == nil {
			t.Fatalf("Verify() with unprotected alg succeeded, want error")
		}
	})
}

func TestMLDSA65_ExternalVectors_WrongKey(t *testing.T) {
	_, tok := loadMLDSAExternal(t, "pq-eat")
	other, _ := loadMLDSAExternal(t, "rw612-tfm-eat")
	m := decodeSign1(t, tok)
	if err := m.Verify(nil, mustVerifierFromKey(t, other)); !errors.Is(err, ErrVerification) {
		t.Fatalf("wrong key: Verify() error = %v, want ErrVerification", err)
	}

	// Any 1952-byte string is a structurally valid ML-DSA-65 public key
	// encoding (t1 coefficients use all 10 bits), so size is the only
	// structural check; the signature check must still fail.
	ff := bytes.Repeat([]byte{0xff}, mldsa.MLDSA65PublicKeySize)
	k, err := NewKeyAKP(AlgorithmMLDSA65, ff, nil)
	if err != nil {
		t.Fatalf("NewKeyAKP(all-0xff) error = %v", err)
	}
	v, err := k.Verifier()
	if err != nil {
		t.Fatalf("Key.Verifier(all-0xff) error = %v", err)
	}
	if err := m.Verify(nil, v); !errors.Is(err, ErrVerification) {
		t.Fatalf("all-0xff key: Verify() error = %v, want ErrVerification", err)
	}
}

// RFC 9964 Section 5: ctx MUST be the empty string.
func TestMLDSA_NonEmptyContextRejected(t *testing.T) {
	sk := mustSeededMLDSA(t, mldsa.MLDSA65(), 1)
	content := []byte("to-be-signed")
	sig, err := sk.Sign(nil, content, &mldsa.Options{Context: "cose"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(AlgorithmMLDSA65, sk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(content, sig); !errors.Is(err, ErrVerification) {
		t.Fatalf("Verify(ctx=\"cose\") error = %v, want ErrVerification", err)
	}
	sig, err = NewSignerMust(t, AlgorithmMLDSA65, sk).Sign(rand.Reader, content)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(sk.PublicKey(), content, sig, &mldsa.Options{Context: "cose"}); err == nil {
		t.Fatalf("signer used a non-empty context")
	}
	if err := mldsa.Verify(sk.PublicKey(), content, sig, nil); err != nil {
		t.Fatalf("signer output does not verify with empty context: %v", err)
	}
}

func NewSignerMust(t *testing.T, alg Algorithm, key crypto.Signer) Signer {
	t.Helper()
	s, err := NewSigner(alg, key)
	if err != nil {
		t.Fatalf("NewSigner(%v) error = %v", alg, err)
	}
	return s
}

func mustSeededMLDSA(t *testing.T, params mldsa.Parameters, fill byte) *mldsa.PrivateKey {
	t.Helper()
	sk, err := mldsa.NewPrivateKey(params, bytes.Repeat([]byte{fill}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

// Sign1 round trip for all three parameter sets via COSE_Key, with signature
// sizes and cross-parameter-set rejection.
func TestMLDSA_AllParameterSets_RoundTrip(t *testing.T) {
	sets := []struct {
		alg    Algorithm
		params mldsa.Parameters
	}{
		{AlgorithmMLDSA44, mldsa.MLDSA44()},
		{AlgorithmMLDSA65, mldsa.MLDSA65()},
		{AlgorithmMLDSA87, mldsa.MLDSA87()},
	}
	for i, s := range sets {
		t.Run(s.alg.String(), func(t *testing.T) {
			sk := mustSeededMLDSA(t, s.params, byte(0x40+i))
			priv, err := NewKeyFromPrivate(sk)
			if err != nil {
				t.Fatalf("NewKeyFromPrivate() error = %v", err)
			}
			if priv.Algorithm != s.alg {
				t.Fatalf("NewKeyFromPrivate() alg = %v, want %v", priv.Algorithm, s.alg)
			}
			// Private COSE_Key round trip (seed form, RFC 9964 Section 4).
			kb, err := priv.MarshalCBOR()
			if err != nil {
				t.Fatal(err)
			}
			var priv2 Key
			if err := priv2.UnmarshalCBOR(kb); err != nil {
				t.Fatalf("private Key round trip error = %v", err)
			}
			signer, err := priv2.Signer()
			if err != nil {
				t.Fatalf("Key.Signer() error = %v", err)
			}
			msg := NewSign1Message()
			msg.Headers.Protected.SetAlgorithm(s.alg)
			msg.Payload = []byte("payload")
			if err := msg.Sign(rand.Reader, nil, signer); err != nil {
				t.Fatalf("Sign() error = %v", err)
			}
			if len(msg.Signature) != s.params.SignatureSize() {
				t.Fatalf("signature size = %d, want %d", len(msg.Signature), s.params.SignatureSize())
			}
			pub, err := NewKeyFromPublic(sk.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			if _, p := pub.AKP(); p != nil {
				t.Fatalf("NewKeyFromPublic() leaked priv")
			}
			if err := msg.Verify(nil, mustVerifierFromKey(t, pub)); err != nil {
				t.Fatalf("Verify() error = %v", err)
			}
			for j, o := range sets {
				if j == i {
					continue
				}
				if _, err := NewVerifier(o.alg, sk.PublicKey()); !errors.Is(err, ErrInvalidPubKey) {
					t.Fatalf("NewVerifier(%v, %v key) error = %v, want ErrInvalidPubKey", o.alg, s.alg, err)
				}
				if _, err := NewSigner(o.alg, sk); err == nil {
					t.Fatalf("NewSigner(%v, %v key) succeeded, want error", o.alg, s.alg)
				}
			}
		})
	}
}

// AKP COSE_Key decoding must reject malformed or inconsistent keys.
func TestMLDSA_AKPKey_Invalid(t *testing.T) {
	sk := mustSeededMLDSA(t, mldsa.MLDSA65(), 7)
	pub := sk.PublicKey().Bytes()
	seed := sk.Bytes()
	enc := func(m map[int]any) []byte {
		b, err := cbor.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := []struct {
		name string
		key  map[int]any
	}{
		{"pub too short", map[int]any{1: 7, 3: -49, -1: pub[:len(pub)-1]}},
		{"pub too long", map[int]any{1: 7, 3: -49, -1: append(bytes.Clone(pub), 0)}},
		{"ML-DSA-65 pub with alg -48", map[int]any{1: 7, 3: -48, -1: pub}},
		{"ML-DSA-65 pub with alg -50", map[int]any{1: 7, 3: -50, -1: pub}},
		{"AKP with ES256", map[int]any{1: 7, 3: -7, -1: pub}},
		{"AKP without alg", map[int]any{1: 7, -1: pub}},
		{"AKP without pub", map[int]any{1: 7, 3: -49}},
		{"AKP seed-only", map[int]any{1: 7, 3: -49, -2: seed}},
		{"pub as text", map[int]any{1: 7, 3: -49, -1: string(pub)}},
		{"seed 31 bytes", map[int]any{1: 7, 3: -49, -1: pub, -2: seed[:31]}},
		{"seed 33 bytes", map[int]any{1: 7, 3: -49, -1: pub, -2: append(bytes.Clone(seed), 0)}},
		{"expanded private key", map[int]any{1: 7, 3: -49, -1: pub, -2: make([]byte, 4032)}},
		{"OKP Ed25519 with alg -49", map[int]any{1: 1, 3: -49, -1: 6, -2: make([]byte, 32)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var k Key
			err := k.UnmarshalCBOR(enc(tc.key))
			if err == nil {
				// Some inconsistencies may only surface on use.
				if _, err2 := k.Verifier(); err2 == nil {
					t.Fatalf("UnmarshalCBOR() and Verifier() accepted invalid key")
				}
			}
		})
	}

	t.Run("seed does not match pub", func(t *testing.T) {
		other := mustSeededMLDSA(t, mldsa.MLDSA65(), 8)
		var k Key
		if err := k.UnmarshalCBOR(enc(map[int]any{1: 7, 3: -49, -1: pub, -2: other.Bytes()})); err != nil {
			t.Fatalf("UnmarshalCBOR() error = %v", err)
		}
		if _, err := k.PrivateKey(); !errors.Is(err, ErrInvalidPrivKey) {
			t.Fatalf("PrivateKey() error = %v, want ErrInvalidPrivKey", err)
		}
		if _, err := k.Signer(); err == nil {
			t.Fatalf("Signer() succeeded with mismatched seed")
		}
	})
}

// opaqueMLDSASigner is a crypto.Signer that is not *mldsa.PrivateKey, as an
// HSM, KMS or PKCS#11 backed key would be.
type opaqueMLDSASigner struct {
	sk    *mldsa.PrivateKey
	calls int
}

func (o *opaqueMLDSASigner) Public() crypto.PublicKey { return o.sk.Public() }

func (o *opaqueMLDSASigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	o.calls++
	if opts != nil && opts.HashFunc() != 0 {
		return nil, errors.New("opaque signer: pure ML-DSA only")
	}
	return o.sk.Sign(r, msg, opts)
}

// NewSigner documents a generic crypto.Signer; ML-DSA keys held outside
// process memory should work like ECDSA/EdDSA ones do.
func TestMLDSA_GenericCryptoSigner(t *testing.T) {
	sk := mustSeededMLDSA(t, mldsa.MLDSA65(), 9)
	o := &opaqueMLDSASigner{sk: sk}
	signer, err := NewSigner(AlgorithmMLDSA65, o)
	if err != nil {
		t.Fatalf("NewSigner(ML-DSA-65, generic crypto.Signer) error = %v", err)
	}
	msg := NewSign1Message()
	msg.Headers.Protected.SetAlgorithm(AlgorithmMLDSA65)
	msg.Payload = []byte("payload")
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if o.calls != 1 {
		t.Fatalf("generic signer called %d times, want 1", o.calls)
	}
	v, err := NewVerifier(AlgorithmMLDSA65, sk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := msg.Verify(nil, v); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
}

func TestMLDSA_GenericCryptoSigner_Invalid(t *testing.T) {
	// Generic signer with the wrong parameter set.
	o := &opaqueMLDSASigner{sk: mustSeededMLDSA(t, mldsa.MLDSA44(), 3)}
	if _, err := NewSigner(AlgorithmMLDSA65, o); !errors.Is(err, ErrInvalidPrivKey) {
		t.Fatalf("NewSigner(ML-DSA-65, ML-DSA-44 signer) error = %v, want ErrInvalidPrivKey", err)
	}
	// Non ML-DSA key for an ML-DSA alg.
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := NewSigner(AlgorithmMLDSA65, edKey); !errors.Is(err, ErrInvalidPubKey) {
		t.Fatalf("NewSigner(ML-DSA-65, ed25519) error = %v, want ErrInvalidPubKey", err)
	}
	// ML-DSA key for a non ML-DSA alg.
	sk := mustSeededMLDSA(t, mldsa.MLDSA65(), 4)
	for _, alg := range []Algorithm{AlgorithmEdDSA, AlgorithmES256, AlgorithmPS256} {
		if _, err := NewSigner(alg, sk); err == nil {
			t.Fatalf("NewSigner(%v, ML-DSA-65 key) succeeded, want error", alg)
		}
	}
	// Verifier given a private key instead of a public key.
	if _, err := NewVerifier(AlgorithmMLDSA65, sk); !errors.Is(err, ErrInvalidPubKey) {
		t.Fatalf("NewVerifier(ML-DSA-65, *mldsa.PrivateKey) error = %v, want ErrInvalidPubKey", err)
	}
}
