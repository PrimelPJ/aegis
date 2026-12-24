package store

import (
	"testing"

	"github.com/PrimelPJ/aegis/internal/keys"
)

func TestVerifyFailsWhenLogLostEventsCoveredByCheckpoint(t *testing.T) {
	st, _ := newStore(t)
	seed(t, st, 5)
	if _, err := st.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	if res := st.Verify(); !res.OK {
		t.Fatalf("verify before tampering: %+v", res)
	}
	// Simulate a log that lost its last two events after the checkpoint.
	st.nextSeq = 3
	st.index = st.index[:3]
	st.leafHashes = st.leafHashes[:3]
	if res := st.Verify(); res.OK {
		t.Fatalf("verify passed on a log shorter than its checkpoint: %+v", res)
	}
}

func TestVerifyFailsWhenCheckpointWasEdited(t *testing.T) {
	st, _ := newStore(t)
	seed(t, st, 4)
	if _, err := st.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	st.checkpts[0].MerkleRoot[0] ^= 0xFF
	if res := st.Verify(); res.OK {
		t.Fatalf("verify passed with an edited checkpoint: %+v", res)
	}
}

func TestVerifyFailsWhenCheckpointRootDoesNotMatchEvents(t *testing.T) {
	st, _ := newStore(t)
	seed(t, st, 4)
	if _, err := st.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	// Re-sign a wrong root with the real key: the signature is valid but
	// the root is not the one the events produce.
	cp := &st.checkpts[0]
	cp.MerkleRoot[0] ^= 0xFF
	cp.Signature = st.id.Sign(cp.signedBytes())
	if res := st.Verify(); res.OK {
		t.Fatalf("verify passed with a checkpoint root that does not match the events: %+v", res)
	}
}

func TestVerifyPassesWithValidCheckpoints(t *testing.T) {
	st, _ := newStore(t)
	seed(t, st, 3)
	if _, err := st.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	seed(t, st, 2)
	if _, err := st.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	if res := st.Verify(); !res.OK {
		t.Fatalf("verify failed on a healthy log: %+v", res)
	}
}

func TestVerifyFailsWhenCheckpointSignedByAnotherKey(t *testing.T) {
	st, _ := newStore(t)
	seed(t, st, 4)
	if _, err := st.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	// Re-sign the checkpoint with a different key and embed that key. The
	// signature is valid against the embedded key, but the signer is not
	// this server.
	other, err := keys.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cp := &st.checkpts[0]
	cp.PublicKey = append([]byte(nil), other.Pub...)
	cp.Signature = other.Sign(cp.signedBytes())
	if !cp.VerifySignature() {
		t.Fatal("test setup: forged checkpoint should verify against its own embedded key")
	}
	if res := st.Verify(); res.OK {
		t.Fatalf("verify passed with a checkpoint signed by another key: %+v", res)
	}
}
