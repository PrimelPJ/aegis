//go:build linux

package store

import (
	"os"
	"os/signal"
	"syscall"
	"testing"

	"github.com/PrimelPJ/aegis/internal/audit"
)

// limitFileSize caps how large a file this process may grow (like a full
// disk, but local to the test) and restores the old limit afterwards.
func limitFileSize(t *testing.T, bytes uint64) {
	t.Helper()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Skipf("getrlimit: %v", err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	lim := syscall.Rlimit{Cur: bytes, Max: old.Max}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
		t.Skipf("setrlimit: %v", err)
	}
	t.Cleanup(func() {
		syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old)
		signal.Reset(syscall.SIGXFSZ)
	})
}

// A write that fails half way (disk full) must not leave bytes behind. If it
// does, the next record lands after them, its recorded offset is wrong, and
// the log can no longer be read back or recovered.
func TestFailedAppendLeavesNoPartialRecordBehind(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	seed(t, st, 3)

	info, err := os.Stat(st.segments[0].path)
	if err != nil {
		t.Fatal(err)
	}
	goodSize := info.Size()

	// Room for the 4 byte header and a few payload bytes, not the whole record.
	limitFileSize(t, uint64(goodSize)+10)
	if _, err := st.Append(audit.Event{Actor: "svc", Action: "object.read", Resource: "doc", Outcome: "success"}); err == nil {
		t.Fatal("expected the append to fail when the file cannot grow")
	}

	info, err = os.Stat(st.segments[0].path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != goodSize {
		t.Fatalf("failed append left %d stray bytes in the segment", info.Size()-goodSize)
	}
}

func TestAppendWorksAfterAFailedAppend(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	seed(t, st, 3)

	info, _ := os.Stat(st.segments[0].path)
	func() {
		limitFileSize(t, uint64(info.Size())+10)
		if _, err := st.Append(audit.Event{Actor: "svc", Action: "object.read"}); err == nil {
			t.Fatal("expected the append to fail")
		}
	}()
	// Limit is lifted by the cleanup only at test end, so lift it here too.
	lim := syscall.Rlimit{Cur: ^uint64(0), Max: ^uint64(0)}
	_ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim)

	seed(t, st, 2)
	if res := st.Verify(); !res.OK {
		t.Fatalf("log is not readable after a failed append: %s", res.Detail)
	}
	st.Close()

	reopened, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatalf("reopen after a failed append: %v", err)
	}
	defer reopened.Close()
	if reopened.Len() != 5 {
		t.Fatalf("expected 5 events after reopen, got %d", reopened.Len())
	}
	if res := reopened.Verify(); !res.OK {
		t.Fatalf("reopened log does not verify: %s", res.Detail)
	}
}
