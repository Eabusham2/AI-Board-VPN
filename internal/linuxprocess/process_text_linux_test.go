//go:build linux

package linuxprocess

import (
	"bytes"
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
