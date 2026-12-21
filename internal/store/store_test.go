package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/PrimelPJ/aegis/internal/audit"
	"github.com/PrimelPJ/aegis/internal/merkle"
)

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := Open(dir, 1024) // tiny segments to exercise rollover
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st, dir
}

func seed(t *testing.T, st *Store, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		_, err := st.Append(audit.Event{
			Actor: "svc", Action: "object.read", Resource: "doc", Outcome: "success",
		})
		if err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
}

func TestAppendAndGet(t *testing.T) {
	st, _ := newStore(t)
	seed(t, st, 200) // forces multiple segments at 1 KiB

	if st.Len() != 200 {
		t.Fatalf("expected 200 events, got %d", st.Len())
	}
	e, err := st.Get(150)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if e.Seq != 150 {
		t.Fatalf("expected seq 150, got %d", e.Seq)
	}
	if st.Verify().OK != true {
		t.Fatal("freshly written log must verify")
	}
}

func TestRecoveryRebuildsState(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 512)
	if err != nil {
		t.Fatal(err)
	}
	seed(t, st, 120)
	headBefore := st.Head()
	st.Close()

	// Reopen: state must be fully reconstructed from disk.
	st2, err := Open(dir, 512)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st2.Close()
	if st2.Len() != 120 {
		t.Fatalf("recovery lost events: %d", st2.Len())
	}
	if string(st2.Head()) != string(headBefore) {
		t.Fatal("recovered head hash differs")
	}
	// New appends must continue the original chain.
	if _, err := st2.Append(audit.Event{Actor: "a", Action: "b"}); err != nil {
		t.Fatal(err)
	}
	if !st2.Verify().OK {
		t.Fatal("chain broken after recovery + append")
	}
}

func TestCheckpointSignedAndProvable(t *testing.T) {
	st, _ := newStore(t)
	seed(t, st, 40)

	cp, err := st.Checkpoint()
	if err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	if !cp.VerifySignature() {
		t.Fatal("checkpoint signature must verify")
	}
	proof, _, err := st.ProveInclusion(17)
	if err != nil {
		t.Fatalf("prove: %v", err)
	}
	if err := proof.Verify(); err != nil {
		t.Fatalf("inclusion proof failed: %v", err)
	}
}

// TestOnDiskTamperDetected is the headline adversarial test: an
// attacker with filesystem access edits a persisted segment. The store
// must detect it on the next verification.
func TestOnDiskTamperDetected(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	seed(t, st, 30)
	st.Close()

	seg := filepath.Join(dir, "segment-"+pad(0)+".log")
	raw, err := os.ReadFile(seg)
	if err != nil {
		t.Fatal(err)
	}
	// Flip the outcome of an event directly in the file.
	tampered := replaceFirst(raw, []byte(`"outcome":"success"`), []byte(`"outcome":"FAILUR3"`))
	if string(tampered) == string(raw) {
		t.Fatal("test setup: nothing was tampered")
	}
	if err := os.WriteFile(seg, tampered, 0o644); err != nil {
		t.Fatal(err)
	}

	st2, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	res := st2.Verify()
	if res.OK {
		t.Fatal("on-disk tampering went undetected")
	}
	t.Logf("tamper correctly detected: %s", res.Detail)
}

func pad(n int) string {
	s := []byte("00000000000000000000")
	d := []byte{}
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	if len(d) == 0 {
		d = []byte("0")
	}
	copy(s[len(s)-len(d):], d)
	return string(s)
}

func replaceFirst(hay, old, new []byte) []byte {
	idx := indexOf(hay, old)
	if idx < 0 {
		return hay
	}
	out := make([]byte, 0, len(hay)-len(old)+len(new))
	out = append(out, hay[:idx]...)
	out = append(out, new...)
	out = append(out, hay[idx+len(old):]...)
	return out
}

func indexOf(hay, needle []byte) int {
outer:
	for i := 0; i+len(needle) <= len(hay); i++ {
		for j := range needle {
			if hay[i+j] != needle[j] {
				continue outer
			}
		}
		return i
	}
	return -1
}

// A crash mid-write leaves a partial record at the end of the last
// segment. After restart, new events must still be readable and the
// log must survive a second restart.
func TestRecoveryAfterTornTail(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	seed(t, st, 3)
	st.Close()

	// Simulate a torn write: a full header promising 100 bytes, but only 10 present.
	seg := filepath.Join(dir, segmentName(0))
	f, err := os.OpenFile(seg, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{0, 0, 0, 100, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}); err != nil {
		t.Fatal(err)
	}
	f.Close()

	st, err = Open(dir, 1<<20)
	if err != nil {
		t.Fatalf("reopen after torn tail: %v", err)
	}
	if st.Len() != 3 {
		t.Fatalf("expected 3 events after recovery, got %d", st.Len())
	}
	seed(t, st, 2)
	if res := st.Verify(); !res.OK {
		t.Fatalf("verify after append: %+v", res)
	}
	st.Close()

	st, err = Open(dir, 1<<20)
	if err != nil {
		t.Fatalf("second reopen: %v", err)
	}
	defer st.Close()
	if st.Len() != 5 {
		t.Fatalf("expected 5 events after second reopen, got %d", st.Len())
	}
	if res := st.Verify(); !res.OK {
		t.Fatalf("verify after second reopen: %+v", res)
	}
}

func TestProveInclusionErrorsWhenLogShorterThanCheckpoint(t *testing.T) {
	st, _ := newStore(t)
	seed(t, st, 5)
	if _, err := st.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	// Simulate a log that lost its tail after the checkpoint was signed.
	st.leafHashes = st.leafHashes[:3]
	if _, _, err := st.ProveInclusion(1); err == nil {
		t.Fatal("expected an error, not a panic or a proof")
	}
}

func TestCheckpointNotKeptWhenPersistFails(t *testing.T) {
	st, dir := newStore(t)
	seed(t, st, 3)

	// A directory where the temp file should go makes the write fail.
	if err := os.Mkdir(filepath.Join(dir, "checkpoints.json.tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Checkpoint(); err == nil {
		t.Fatal("expected an error when the checkpoint cannot be saved")
	}
	if _, ok := st.LatestCheckpoint(); ok {
		t.Fatal("a checkpoint that was not saved must not be served from memory")
	}
	if _, _, err := st.ProveInclusion(0); err == nil {
		t.Fatal("proofs must not be issued against an unsaved checkpoint")
	}

	// After the problem is fixed the next checkpoint gets ID 1, matching disk.
	if err := os.Remove(filepath.Join(dir, "checkpoints.json.tmp")); err != nil {
		t.Fatal(err)
	}
	cp, err := st.Checkpoint()
	if err != nil {
		t.Fatalf("checkpoint after recovery: %v", err)
	}
	if cp.ID != 1 {
		t.Fatalf("expected checkpoint id 1, got %d", cp.ID)
	}
}

func TestOpenReadOnlyLeavesTheDirectoryAlone(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	seed(t, st, 3)
	st.Close()

	seg := filepath.Join(dir, segmentName(0))
	f, err := os.OpenFile(seg, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{0, 0, 0, 100, 1, 2, 3}); err != nil { // torn record
		t.Fatal(err)
	}
	f.Close()
	before, _ := os.ReadFile(seg)

	ro, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	defer ro.Close()
	if ro.Len() != 3 {
		t.Fatalf("expected 3 events, got %d", ro.Len())
	}
	if n := ro.TrailingBytes(); n != 7 {
		t.Fatalf("expected 7 trailing bytes, got %d", n)
	}
	if _, err := ro.Append(audit.Event{Actor: "a", Action: "x"}); err == nil {
		t.Fatal("append on a read-only store must fail")
	}
	if _, err := ro.Checkpoint(); err == nil {
		t.Fatal("checkpoint on a read-only store must fail")
	}
	after, _ := os.ReadFile(seg)
	if string(before) != string(after) {
		t.Fatal("read-only open changed the segment file")
	}
}

func TestOpenReadOnlyDoesNotCreateAnything(t *testing.T) {
	dir := t.TempDir()
	ro, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatalf("open empty dir: %v", err)
	}
	ro.Close()
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("read-only open created %d entries in an empty directory", len(entries))
	}
	if _, err := OpenReadOnly(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("opening a missing directory must fail")
	}
}

// The checkpoint root is the Merkle tree over the raw event hashes. The
// leaves are not prefixed with 0x00; only interior nodes are domain
// separated. An outside auditor needs this exact format to recompute a root.
func TestCheckpointRootIsTreeOverRawEventHashes(t *testing.T) {
	st, _ := newStore(t)
	seed(t, st, 5)
	cp, err := st.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	events, err := st.Range(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw := make([][]byte, len(events))
	prefixed := make([][]byte, len(events))
	for i, e := range events {
		raw[i] = e.Hash
		prefixed[i] = merkle.HashLeaf(e.Hash)
	}
	if !bytes.Equal(cp.MerkleRoot, merkle.New(raw).Root()) {
		t.Fatal("checkpoint root is not the tree over the raw event hashes")
	}
	if bytes.Equal(cp.MerkleRoot, merkle.New(prefixed).Root()) {
		t.Fatal("checkpoint root unexpectedly uses 0x00 prefixed leaves")
	}
}
