//go:build linux

package linuxprocess

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

func TestLiveTextLimits(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "record")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var page [4096]byte
	for _, limit := range []int{37, 4096, 8192, 65536} {
		for _, n := range []int{1, limit, limit + 1, 0, min(limit, 16389), 17} {
			if err := f.Truncate(0); err != nil {
				t.Fatal(err)
			}
			body := bytes.Repeat([]byte{byte(n)}, n)
			if written, err := f.WriteAt(body, 0); err != nil || written != n {
				t.Fatalf("temporary record: %d %v", written, err)
			}
			if _, err = f.Seek(0, 0); err != nil {
				t.Fatal(err)
			}
			got, readErr := readProcessText(f, page[:], limit)
			if n == 0 || n > limit {
				if got != nil || readErr == nil {
					t.Fatal("accepted empty or oversized record", n)
				}
			} else if readErr != nil || !bytes.Equal(got, body) {
				t.Fatal("stale or truncated record", n, readErr)
			}
		}
	}
	if _, err := readProcessText(nil, page[:], 8192); err == nil {
		t.Fatal("missing descriptor")
	}
}
func TestLiveStatBoundaries(t *testing.T) {
	// The executable name may contain spaces, parentheses and newlines.
	makeStat := func(count int) []byte {
		a := strings.Fields("S 1" + strings.Repeat(" 0", max(count-2, 0)))
		if len(a) > 19 {
			a[19] = "18446744073709551614"
		}
		return []byte("302 (foo (x)\n bar)) " + strings.Join(a, "\t") + "\n")
	}
	for _, count := range []int{19, 20, 52, 64, 65, 256} {
		body := makeStat(count)
		got, err := ParseStat(body)
		if count < 20 || count > 64 {
			if err == nil {
				t.Fatal("accepted bad stat length", count)
			}
			continue
		}
		clear(body)
		if err != nil || got.ProcessID != 302 || got.ParentID != 1 || got.State != 'S' || got.Start != 18446744073709551614 {
			t.Fatal("incomplete birth identity", count, err)
		}
	}
	stat := string(makeStat(20))
	for _, bad := range []string{"0" + stat, strings.Replace(stat, "S\t1", "S\t01", 1), strings.Replace(stat, "S\t", "SS\t", 1), strings.Replace(stat, "18446744073709551614", "0", 1), strings.Replace(stat, "18446744073709551614", "18446744073709551616", 1), stat + strings.Repeat(" ", 8192)} {
		if _, e := ParseStat([]byte(bad)); e == nil {
			t.Fatal("invalid stat accepted")
		}
	}
	identity := "Pid:\t302\nTgid:\t302\nPPid:\t1\nNSpid:\t302 7\nNStgid:\t302 7\nUid:\t0 0 0 0\nGid:\t0 0 0 0\n"
	if e := statusIdentity([]byte(identity), 7, 302, 1); e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{identity + "Pid:\t302\n", strings.Replace(identity, "302 7", "302 8", 1), strings.Replace(identity, "0 0 0 0", "0 0 1 0", 1), strings.Replace(identity, "PPid:", "Other:", 1)} {
		if statusIdentity([]byte(v), 7, 302, 1) == nil {
			t.Fatal("invalid ownership accepted")
		}
	}
}

func TestRepeatedProcessReadback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("privileged native owner")
	}
	w, err := CaptureSelf(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close(t.Context())
	before, err := w.Current(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if before.ProcessID != os.Getpid() {
		t.Fatal("wrong process")
	}
	// Repeated checks must read the live task. Never substitute a saved
	// observation after a cancelled check or a lost namespace witness.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = w.Current(ctx); err == nil {
		t.Fatal("cancelled check passed")
	}
	for range 10 {
		got, e := w.Current(t.Context())
		if e != nil || got != before {
			t.Fatal("live process changed", e)
		}
	}
	if _, err = w.text("status", 1, w.scratch[:]); err == nil {
		t.Fatal("truncated status")
	}
	if _, err = w.text("ns/net", 4096, w.scratch[:]); err == nil {
		t.Fatal("followed task link as text")
	}
	if _, err = w.text("../status", 4096, w.scratch[:]); err == nil {
		t.Fatal("non-task path")
	}
	original := w.network
	w.network = w.namespace
	_, err = w.Current(t.Context())
	w.network = original
	if err == nil {
		t.Fatal("replaced namespace was not detected")
	}
	if _, err = w.Current(t.Context()); err == nil {
		t.Fatal("revoked witness revived")
	}
}

func TestTemporaryTaskFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("privileged native owner")
	}
	w, e := CaptureSelf(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close(t.Context())
	before, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	// Directory and long-lived files retain their owners. A short stat read
	// needs only the checked descriptor and the witness's bounded scratch.
	if allocs := testing.AllocsPerRun(64, func() {
		if _, e := w.text("stat", 8192, w.scratch[:]); e != nil {
			t.Fatal(e)
		}
	}); allocs > 2 {
		t.Fatalf("temporary task file wrappers allocated %.1f objects", allocs)
	}
	after, err := os.ReadDir("/proc/self/fd")
	if err != nil || len(after) > len(before) {
		t.Fatal("temporary task file leaked", err)
	}
}
