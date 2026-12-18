package store

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A damaged length header in the middle of a sealed (non-final) segment is
// corruption, not a torn write. Recovery must refuse to open the store and
// must leave the file as it found it, so the evidence is kept.
func TestRecoveryDoesNotTruncateSealedSegmentOnCorruptHeader(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 512) // tiny segments so the log spans several files
	if err != nil {
		t.Fatal(err)
	}
	seed(t, st, 12)
	st.Close()

	first := filepath.Join(dir, segmentName(0))
	before, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt the length header of the second record so it claims far more
	// bytes than the file holds.
	rec0 := int(binary.BigEndian.Uint32(before[:4])) + recordHeaderLen
	damaged := append([]byte(nil), before...)
	binary.BigEndian.PutUint32(damaged[rec0:rec0+4], 1<<30)
	if err := os.WriteFile(first, damaged, 0o644); err != nil {
		t.Fatal(err)
	}

	if st, err := Open(dir, 512); err == nil {
		st.Close()
		t.Fatal("Open succeeded on a log with a corrupt record in a sealed segment")
	}

	after, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(damaged) {
		t.Fatalf("recovery cut the sealed segment from %d to %d bytes", len(damaged), len(after))
	}
}

// A length header that is far larger than the file must not make recovery
// allocate that much memory. In the last segment it is treated as a torn
// write, as before, but nothing close to 4 GiB may be allocated on the way.
func TestRecoveryDoesNotAllocateForOversizedLengthHeader(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	seed(t, st, 3)
	st.Close()

	path := filepath.Join(dir, segmentName(0))
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	torn := append(append([]byte(nil), good...), 0xFF, 0xFF, 0xFF, 0xFF, 'x', 'y')
	if err := os.WriteFile(path, torn, 0o644); err != nil {
		t.Fatal(err)
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	st, err = Open(dir, 0)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if got := after.TotalAlloc - before.TotalAlloc; got > 64<<20 {
		t.Fatalf("recovery allocated %d MiB for a bogus length header", got>>20)
	}
	if st.Len() != 3 {
		t.Fatalf("got %d events after recovery, want 3", st.Len())
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != int64(len(good)) {
		t.Fatalf("torn tail not removed: size %d, want %d", info.Size(), len(good))
	}
}
