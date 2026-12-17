package schnorrkel_test

import (
	"fmt"
	"testing"

	"github.com/ChainSafe/go-schnorrkel"

	"github.com/gtank/merlin"
	r255 "github.com/gtank/ristretto255"
	"github.com/stretchr/testify/require"
)

func ExampleVerifyBatch() {
	num := 16
	transcripts := make([]*merlin.Transcript, num)
	sigs := make([]*schnorrkel.Signature, num)
	pubkeys := make([]*schnorrkel.PublicKey, num)

	for i := 0; i < num; i++ {
		transcript := merlin.NewTranscript(fmt.Sprintf("hello_%d", i))
		priv, pub, err := schnorrkel.GenerateKeypair()
		if err != nil {
			panic(err)
		}

		sigs[i], err = priv.Sign(transcript)
		if err != nil {
			panic(err)
		}

		transcripts[i] = merlin.NewTranscript(fmt.Sprintf("hello_%d", i))
		pubkeys[i] = pub
	}

	ok, err := schnorrkel.VerifyBatch(transcripts, sigs, pubkeys)
	if err != nil {
		panic(err)
	}

	if !ok {
		fmt.Println("failed to batch verify signatures")
		return
	}

	fmt.Println("batch verified signatures")
	// Output: batch verified signatures
}

func ExampleBatchVerifier() {
	num := 16
	v := schnorrkel.NewBatchVerifier()

	for i := 0; i < num; i++ {
		transcript := merlin.NewTranscript(fmt.Sprintf("hello_%d", i))
		priv, pub, err := schnorrkel.GenerateKeypair()
		if err != nil {
			panic(err)
		}

		sig, err := priv.Sign(transcript)
		if err != nil {
			panic(err)
		}

		transcript = merlin.NewTranscript(fmt.Sprintf("hello_%d", i))
		err = v.Add(transcript, sig, pub)
		if err != nil {
			panic(err)
		}
	}

	ok := v.Verify()
	if !ok {
		fmt.Println("failed to batch verify signatures")
		return
	}

	fmt.Println("batch verified signatures")
	// Output: batch verified signatures
}

func TestBatchVerify(t *testing.T) {
	num := 16
	transcripts := make([]*merlin.Transcript, num)
	sigs := make([]*schnorrkel.Signature, num)
	pubkeys := make([]*schnorrkel.PublicKey, num)

	for i := 0; i < num; i++ {
		transcript := merlin.NewTranscript(fmt.Sprintf("hello_%d", i))
		priv, pub, err := schnorrkel.GenerateKeypair()
		require.NoError(t, err)

		sigs[i], err = priv.Sign(transcript)
		require.NoError(t, err)

		transcripts[i] = merlin.NewTranscript(fmt.Sprintf("hello_%d", i))
		pubkeys[i] = pub
	}

	ok, err := schnorrkel.VerifyBatch(transcripts, sigs, pubkeys)
	require.NoError(t, err)
	require.True(t, ok)
}

func TestBatchVerify_Bad(t *testing.T) {
	num := 16
	transcripts := make([]*merlin.Transcript, num)
	sigs := make([]*schnorrkel.Signature, num)
	pubkeys := make([]*schnorrkel.PublicKey, num)

	for i := 0; i < num; i++ {
		transcript := merlin.NewTranscript(fmt.Sprintf("hello_%d", i))
		priv, pub, err := schnorrkel.GenerateKeypair()
		require.NoError(t, err)

		sigs[i], err = priv.Sign(transcript)
		require.NoError(t, err)

		transcripts[i] = merlin.NewTranscript(fmt.Sprintf("hello_%d", i))
		pubkeys[i] = pub
	}

	transcripts[6] = merlin.NewTranscript(fmt.Sprintf("hello_%d", 999))
	ok, err := schnorrkel.VerifyBatch(transcripts, sigs, pubkeys)
	require.NoError(t, err)
	require.False(t, ok)
}

func TestBatchVerifier(t *testing.T) {
	num := 16
	v := schnorrkel.NewBatchVerifier()

	for i := 0; i < num; i++ {
		transcript := merlin.NewTranscript(fmt.Sprintf("hello_%d", i))
		priv, pub, err := schnorrkel.GenerateKeypair()
		require.NoError(t, err)

		sig, err := priv.Sign(transcript)
		require.NoError(t, err)

		transcript = merlin.NewTranscript(fmt.Sprintf("hello_%d", i))
		err = v.Add(transcript, sig, pub)
		require.NoError(t, err)
	}

	ok := v.Verify()
	require.True(t, ok)
}

// forgeIdentityKeySignature returns the identity public key along with a signature (R = s*B, s) that
// satisfies the verification equation for that key on any message, without knowledge of a secret key.
func forgeIdentityKeySignature(t *testing.T) (*schnorrkel.PublicKey, *schnorrkel.Signature) {
	t.Helper()

	pub, err := schnorrkel.NewPublicKey([schnorrkel.PublicKeySize]byte{})
	require.NoError(t, err)

	s, err := schnorrkel.NewRandomScalar()
	require.NoError(t, err)
	r := r255.NewElement().ScalarBaseMult(s)

	enc := [schnorrkel.SignatureSize]byte{}
	copy(enc[:32], r.Encode(nil))
	copy(enc[32:], s.Encode(nil))
	enc[63] |= 128

	sig := &schnorrkel.Signature{}
	require.NoError(t, sig.Decode(enc))
	return pub, sig
}

func newSignedTranscript(t *testing.T, label string) (
	*merlin.Transcript, *schnorrkel.Signature, *schnorrkel.PublicKey) {
	t.Helper()

	priv, pub, err := schnorrkel.GenerateKeypair()
	require.NoError(t, err)
	sig, err := priv.Sign(merlin.NewTranscript(label))
	require.NoError(t, err)
	return merlin.NewTranscript(label), sig, pub
}

func TestVerifyBatch_PublicKeyAtInfinity(t *testing.T) {
	pub, sig := forgeIdentityKeySignature(t)

	// single verification rejects the key, so batch verification must as well
	_, err := pub.Verify(sig, merlin.NewTranscript("forged"))
	require.ErrorIs(t, err, schnorrkel.ErrPublicKeyAtInfinity)

	goodTranscript, goodSig, goodPub := newSignedTranscript(t, "hello")
	ok, err := schnorrkel.VerifyBatch(
		[]*merlin.Transcript{goodTranscript, merlin.NewTranscript("forged")},
		[]*schnorrkel.Signature{goodSig, sig},
		[]*schnorrkel.PublicKey{goodPub, pub},
	)
	require.ErrorIs(t, err, schnorrkel.ErrPublicKeyAtInfinity)
	require.False(t, ok)
}

func TestBatchVerifier_PublicKeyAtInfinity(t *testing.T) {
	pub, sig := forgeIdentityKeySignature(t)

	v := schnorrkel.NewBatchVerifier()
	err := v.Add(merlin.NewTranscript("forged"), sig, pub)
	require.ErrorIs(t, err, schnorrkel.ErrPublicKeyAtInfinity)
}

// The batch must not verify once an entry was rejected, even if the caller ignores the error from Add.
func TestBatchVerifier_FailedAdd(t *testing.T) {
	identityPub, identitySig := forgeIdentityKeySignature(t)
	_, goodSig, goodPub := newSignedTranscript(t, "hello")

	tests := map[string]struct {
		transcript *merlin.Transcript
		sig        *schnorrkel.Signature
		pub        *schnorrkel.PublicKey
	}{
		"identity public key": {merlin.NewTranscript("hello"), identitySig, identityPub},
		"nil transcript":      {nil, goodSig, goodPub},
		"nil signature":       {merlin.NewTranscript("hello"), nil, goodPub},
		"nil public key":      {merlin.NewTranscript("hello"), goodSig, nil},
		"unset signature":     {merlin.NewTranscript("hello"), &schnorrkel.Signature{}, goodPub},
		"unset public key":    {merlin.NewTranscript("hello"), goodSig, &schnorrkel.PublicKey{}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			v := schnorrkel.NewBatchVerifier()
			require.Error(t, v.Add(tt.transcript, tt.sig, tt.pub))
			require.False(t, v.Verify())

			transcript, sig, pub := newSignedTranscript(t, "good")
			require.NoError(t, v.Add(transcript, sig, pub))
			require.False(t, v.Verify())
		})
	}
}

func TestVerifyBatch_InvalidInputs(t *testing.T) {
	tests := map[string]struct {
		modify func([]*merlin.Transcript, []*schnorrkel.Signature, []*schnorrkel.PublicKey)
		err    string
	}{
		"transcript": {
			modify: func(ts []*merlin.Transcript, _ []*schnorrkel.Signature, _ []*schnorrkel.PublicKey) { ts[1] = nil },
			err:    "transcript provided was nil",
		},
		"signature": {
			modify: func(_ []*merlin.Transcript, sigs []*schnorrkel.Signature, _ []*schnorrkel.PublicKey) { sigs[1] = nil },
			err:    "signature provided was nil",
		},
		"public key": {
			modify: func(_ []*merlin.Transcript, _ []*schnorrkel.Signature, pubs []*schnorrkel.PublicKey) { pubs[1] = nil },
			err:    "public key provided was nil",
		},
		"unset signature": {
			modify: func(_ []*merlin.Transcript, sigs []*schnorrkel.Signature, _ []*schnorrkel.PublicKey) {
				sigs[1] = &schnorrkel.Signature{}
			},
			err: "signature is not set",
		},
		"unset public key": {
			modify: func(_ []*merlin.Transcript, _ []*schnorrkel.Signature, pubs []*schnorrkel.PublicKey) {
				pubs[1] = &schnorrkel.PublicKey{}
			},
			err: "public key is not set",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			transcripts := make([]*merlin.Transcript, 2)
			sigs := make([]*schnorrkel.Signature, 2)
			pubkeys := make([]*schnorrkel.PublicKey, 2)
			for i := range transcripts {
				transcripts[i], sigs[i], pubkeys[i] = newSignedTranscript(t, fmt.Sprintf("hello_%d", i))
			}
			tt.modify(transcripts, sigs, pubkeys)

			require.NotPanics(t, func() {
				ok, err := schnorrkel.VerifyBatch(transcripts, sigs, pubkeys)
				require.EqualError(t, err, tt.err)
				require.False(t, ok)
			})
		})
	}
}
