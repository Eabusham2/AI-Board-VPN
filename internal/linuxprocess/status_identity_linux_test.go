//go:build linux

package linuxprocess

import (
	"bytes"
	"strings"
	"testing"
)

func TestStatusIdentityRecords(t *testing.T) {
	b := []byte("Tgid:\t444\nPPid:\t111\nUid:\t0 0 0 0\nNStgid:\t444 22 7\nPid:\t444\nGid:\t0 0 0 0\nNSpid:\t444 22 7\n")
	test := func(raw []byte) error { return statusIdentity(raw, 7, 444, 111) }
	if err := test(b); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	for _, line := range lines {
		if test(bytes.Replace(b, line, nil, 1)) == nil || test(append(append([]byte{}, b...), line...)) == nil {
			t.Fatal("missing or repeated task field")
		}
		if test(bytes.Replace(b, line, append(bytes.Clone(line), []byte(" 0")...), 1)) == nil {
			t.Fatal("extra task field")
		}
	}
	for _, bad := range []string{"444", "0444 22 7", "444 022 7", "444 0 7", "444 +1 7", "444 4294967296 7", "444 22 8", "444 22 7 0", "444 " + strings.Repeat("2 ", 31) + "7"} {
		if test(bytes.Replace(b, []byte("444 22 7"), []byte(bad), 1)) == nil {
			t.Fatal("bad namespace mapping", bad)
		}
	}
	if test(bytes.ReplaceAll(b, []byte("444 22 7"), []byte("444\t"+strings.Repeat("2 ", 30)+"7"))) != nil {
		t.Fatal("valid namespace depth")
	}
	if test(bytes.ReplaceAll(b, []byte("0 0 0 0"), []byte("0 0 0 1"))) == nil {
		t.Fatal("changed credentials")
	}
	if test(append(bytes.Clone(b), bytes.Repeat([]byte("x"), 65536)...)) == nil {
		t.Fatal("oversize")
	}
	if testing.AllocsPerRun(100, func() {
		if test(b) != nil {
			t.Fatal("fresh status")
		}
	}) != 0 {
		t.Fatal("reconstructed the native task identity for a second time")
	}
}
