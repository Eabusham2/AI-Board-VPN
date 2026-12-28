// Package linuxprocess retains Linux kernel process witnesses and inherited
// channels. Its serialized observations identify those witnesses; decoding an
// observation never creates a process owner or authorizes native mutation.
package linuxprocess

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

type Object struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

type Observation struct {
	BootID           string `json:"boot_id"`
	ProcessID        int    `json:"process_id"`
	ProcProcessID    int    `json:"proc_process_id"`
	ProcParentID     int    `json:"proc_parent_id"`
	StartTicks       uint64 `json:"start_ticks"`
	Image            Object `json:"image"`
	NetworkNamespace Object `json:"network_namespace"`
	PIDNamespace     Object `json:"pid_namespace"`
}

type Stat struct {
	ProcessID int
	ParentID  int
	Start     uint64
	State     byte
}

// Linux uses canonical, unsigned decimal task identifiers. Validate the
// original bytes without allocating another decimal string to compare.
func taskDecimal(field []byte, bits int) (uint64, bool) {
	if len(field) == 0 || field[0] < '0' || field[0] > '9' || len(field) > 1 && field[0] == '0' {
		return 0, false
	}
	v, err := strconv.ParseUint(string(field), 10, bits)
	return v, err == nil
}

var invalidStat = errors.New("Linux process has no bounded native stat identity")

// ParseStat reads only the bounded native identity fields. The executable's
// comm may contain spaces and parentheses; it is never treated as a path.
func ParseStat(raw []byte) (Stat, error) {
	invalid := invalidStat
	if len(raw) == 0 || len(raw) > 8192 {
		return Stat{}, invalid
	}
	begin, end := bytes.Index(raw, []byte(" (")), bytes.LastIndex(raw, []byte(") "))
	if begin < 1 || end <= begin+1 {
		return Stat{}, invalid
	}
	pid, ok := taskDecimal(raw[:begin], 31)
	if !ok || pid == 0 {
		return Stat{}, invalid
	}
	// Scan the full record to keep the upper bound even after field 22.
	// Only the state, parent and start time are consumed.
	var result Stat
	result.ProcessID = int(pid)
	count := 0
	for field := range bytes.FieldsSeq(raw[end+2:]) {
		switch count {
		case 0:
			if len(field) != 1 {
				return Stat{}, invalid
			}
			result.State = field[0]
		case 1:
			parent, valid := taskDecimal(field, 31)
			if !valid {
				return Stat{}, invalid
			}
			result.ParentID = int(parent)
		case 19:
			start, valid := taskDecimal(field, 64)
			if !valid || start == 0 {
				return Stat{}, invalid
			}
			result.Start = start
		case 64:
			return Stat{}, invalid
		}
		count++
	}
	if count < 20 {
		return Stat{}, invalid
	}
	return result, nil
}

func ValidBootID(value string) bool {
	if len(value) != 36 || value == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for _, i := range []int{8, 13, 18, 23} {
		if value[i] != '-' {
			return false
		}
	}
	plain := strings.ReplaceAll(value, "-", "")
	raw, err := hex.DecodeString(plain)
	return len(plain) == 32 && err == nil && hex.EncodeToString(raw) == plain
}

func (o Observation) Validate() error {
	if !ValidBootID(o.BootID) || o.ProcessID < 1 || uint64(o.ProcessID) > 1<<31-1 || o.ProcProcessID < 1 || uint64(o.ProcProcessID) > 1<<31-1 ||
		o.ProcParentID < 0 || uint64(o.ProcParentID) > 1<<31-1 || o.StartTicks == 0 || o.Image.Inode == 0 ||
		o.Image.Mode&0170000 != 0100000 || o.Image.Mode&0111 == 0 || o.Image.Mode&06022 != 0 || o.Image.UID != 0 || o.Image.GID != 0 ||
		o.NetworkNamespace.Inode == 0 || o.PIDNamespace.Inode == 0 || o.NetworkNamespace.Mode&0170000 != 0100000 ||
		o.PIDNamespace.Mode&0170000 != 0100000 || (o.NetworkNamespace.Device == o.PIDNamespace.Device && o.NetworkNamespace.Inode == o.PIDNamespace.Inode) {
		return errors.New("Linux process observation lost its exact privileged native identity")
	}
	return nil
}
