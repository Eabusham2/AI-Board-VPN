//go:build linux

package linuxprocess

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"syscall"
)

const procFilesystem = 0x9fa0

// Witness owns an actual /proc task directory and additional kernel-opened
// witnesses. An inherited/transferred directory is never reopened by PID.
// Linux keeps this directory bound to its original task after PID reuse.
// The witness observes identity only; its caller retains launch, wait, journal
// and native-protection authority independently.
type Witness struct {
	sealedImage               *SealedImage
	gate                      chan struct{}
	directory                 *os.File
	directoryIdentity         Object
	image, network, namespace *os.File
	fdinfo                    *os.File
	fdinfoIdentity            Object
	observation               Observation
	complete, revoked, closed bool
	closeErr                  error
	// Only the caller holding gate may read the retained task. Scratch
	// belongs to that observation and is cleared before releasing gate.
	scratch [4096]byte
}

// SetCloseOnExec prevents an inherited file from escaping through a later
// descendant exec. It reads, preserves, sets and verifies the descriptor flags
// while SyscallConn retains this original file; no numeric fd can be recycled
// during the operation. The caller retains the file on both success and error.
func SetCloseOnExec(file *os.File) error {
	if file == nil {
		return errors.New("Linux inherited descriptor has no retained file")
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var nativeErr error
	err = raw.Control(func(fd uintptr) {
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
		if errno != 0 {
			nativeErr = os.NewSyscallError("fcntl(F_GETFD)", errno)
			return
		}
		expected := flags | syscall.FD_CLOEXEC
		if _, _, errno = syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_SETFD, expected); errno != 0 {
			nativeErr = os.NewSyscallError("fcntl(F_SETFD)", errno)
			return
		}
		actual, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
		if errno != 0 {
			nativeErr = os.NewSyscallError("fcntl(F_GETFD) readback", errno)
		} else if actual != expected {
			nativeErr = errors.New("Linux inherited descriptor did not retain its close-on-exec flags")
		}
	})
	return errors.Join(err, nativeErr)
}

func CaptureSelf(ctx context.Context) (*Witness, error) {
	directory, err := os.Open("/proc/self")
	if err != nil {
		return nil, err
	}
	return CaptureDirectory(ctx, directory, os.Getpid())
}

// CaptureDirectory consumes only this exact received descriptor, including
// on a partial failure. It neither scans /proc nor opens /proc/<claimed PID>.
// expectedPID is supplied by actual creation/SCM credentials in the receiver's
// PID namespace, not by a decoded message's claimed sender.
func CaptureDirectory(ctx context.Context, directory *os.File, expectedPID int) (*Witness, error) {
	return captureDirectory(ctx, directory, expectedPID, nil)
}

func captureDirectory(ctx context.Context, directory *os.File, expectedPID int, sealed *SealedImage) (*Witness, error) {
	w := &Witness{directory: directory, gate: make(chan struct{}, 1), sealedImage: sealed}
	defer func() { w.gate <- struct{}{} }()
	if directory != nil {
		if err := SetCloseOnExec(directory); err != nil {
			return w, err
		}
	}
	if ctx == nil || ctx.Err() != nil || directory == nil || expectedPID < 1 || uint64(expectedPID) > 1<<31-1 {
		return w, errors.New("Linux process capture requires its actual retained directory and caller")
	}
	if sealed != nil {
		if err := sealed.Current(); err != nil {
			return w, err
		}
	}
	info, err := directory.Stat()
	if err != nil || !info.IsDir() {
		return w, errors.Join(err, errors.New("Linux process capture did not receive a directory"))
	}
	w.directoryIdentity, err = objectOf(info)
	if err != nil {
		return w, err
	}
	if err = checkProcFilesystem(directory); err != nil {
		return w, err
	}
	if expectedPID == os.Getpid() {
		w.fdinfo, err = w.open("fdinfo", true)
		if err != nil {
			return w, err
		}
		info, statErr := w.fdinfo.Stat()
		w.fdinfoIdentity, err = objectOf(info)
		if statErr != nil || err != nil || !info.IsDir() || checkProcFilesystem(w.fdinfo) != nil {
			return w, errors.Join(statErr, err, errors.New("Linux process lost its original native fdinfo directory"))
		}
	}
	w.image, err = w.open("exe", false)
	if err != nil {
		return w, err
	}
	w.network, err = w.open("ns/net", false)
	if err != nil {
		return w, err
	}
	w.namespace, err = w.open("ns/pid", false)
	if err != nil {
		return w, err
	}
	w.observation, err = w.read(expectedPID)
	if err != nil || w.observation.Validate() != nil {
		return w, errors.Join(err, errors.New("Linux process capture lost its complete native observation"))
	}
	if err := ctx.Err(); err != nil {
		return w, err
	}
	w.complete = true
	return w, nil
}

func objectOf(info os.FileInfo) (Object, error) {
	if info == nil {
		return Object{}, errors.New("Linux process file has no native stat")
	}
	native, ok := info.Sys().(*syscall.Stat_t)
	if !ok || native.Ino == 0 {
		return Object{}, errors.New("Linux process file lost its native inode")
	}
	return Object{Device: uint64(native.Dev), Inode: native.Ino, Mode: native.Mode, UID: native.Uid, GID: native.Gid}, nil
}

func checkProcFilesystem(file *os.File) error {
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var result syscall.Statfs_t
	var nativeErr error
	err = raw.Control(func(fd uintptr) { nativeErr = syscall.Fstatfs(int(fd), &result) })
	if err != nil || nativeErr != nil || result.Type != procFilesystem {
		return errors.Join(err, nativeErr, errors.New("Linux process witness is outside the native proc filesystem"))
	}
	return nil
}

// Only constant kernel task entries reach this helper. exe/ns are intentional
// proc magic links; user-supplied paths and filenames never reach openat.
func (w *Witness) openTaskFD(name string, nofollow bool) (int, error) {
	switch name {
	case "stat", "status", "fdinfo":
		if !nofollow {
			return -1, errors.New("Linux process text read requires a fixed native entry")
		}
	case "exe", "ns/net", "ns/pid":
		if nofollow {
			return -1, errors.New("Linux process object read requires its kernel link")
		}
	default:
		return -1, errors.New("Linux process cannot open an arbitrary task path")
	}
	flags := syscall.O_RDONLY | syscall.O_CLOEXEC
	if nofollow {
		flags |= syscall.O_NOFOLLOW
	}
	if name == "fdinfo" {
		flags |= syscall.O_DIRECTORY
	}
	raw, err := w.directory.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd := -1
	var nativeErr error
	err = raw.Control(func(parent uintptr) { fd, nativeErr = syscall.Openat(int(parent), name, flags, 0) })
	if err != nil || nativeErr != nil {
		return -1, errors.Join(err, nativeErr)
	}
	return fd, nil
}

// Only descriptors retained beyond an immediate read or fstat need an
// os.File and its poller and finalizer. Both paths open the same fixed
// entries relative to the same live directory, with the original flags.
func (w *Witness) open(name string, nofollow bool) (*os.File, error) {
	fd, err := w.openTaskFD(name, nofollow)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "retained-linux-process-"+name), nil
}

func readBounded(file *os.File, maximum int) ([]byte, error) {
	if file == nil {
		return nil, errors.New("Linux process lost a retained read descriptor")
	}
	body, err := io.ReadAll(io.LimitReader(file, int64(maximum+1)))
	if err != nil || len(body) == 0 || len(body) > maximum {
		return nil, errors.Join(err, errors.New("Linux process read exceeds its native bound"))
	}
	return body, nil
}

// These are fresh reads of the retained task on both sides of the
// namespace checks. The normal stat and status records fit in one page.
// Use the same storage for successive observations in this call only.
// Keep the original maximum plus a byte to detect oversized records.
func readProcessText(file io.Reader, storage []byte, maximum int) ([]byte, error) {
	if file == nil || maximum < 1 || maximum > 65536 {
		return nil, errors.New("invalid Linux process text source")
	}
	data := storage[:0]
	for {
		if len(data) == cap(data) {
			next := make([]byte, len(data), min(maximum+1, max(512, cap(data)*2)))
			copy(next, data)
			data = next
		}
		n, err := file.Read(data[len(data):min(cap(data), maximum+1)])
		data = data[:len(data)+n]
		if err == io.EOF && len(data) > 0 && len(data) <= maximum {
			return data, nil
		}
		if err != nil || n == 0 || len(data) > maximum {
			return nil, errors.Join(err, errors.New("Linux process read exceeds its native bound"))
		}
	}
}

// A task text descriptor is private to one synchronous bounded read.
type taskTextFD int

func (fd taskTextFD) Read(p []byte) (int, error) {
	for {
		n, err := syscall.Read(int(fd), p)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, io.EOF
		}
		return n, nil
	}
}

func (w *Witness) text(name string, maximum int, storage []byte) ([]byte, error) {
	fd, err := w.openTaskFD(name, true)
	if err != nil {
		return nil, err
	}
	body, readErr := readProcessText(taskTextFD(fd), storage, maximum)
	return body, errors.Join(readErr, syscall.Close(fd))
}

// Reopen and compare the live entry on each observation. A Linux
// os.SameFile check compares the device and inode. The retained file's
// full identity, seals and link count are still checked by the caller.
func (w *Witness) sameTaskObject(name string, expected Object) error {
	fd, err := w.openTaskFD(name, false)
	if err != nil {
		return err
	}
	var actual syscall.Stat_t
	for {
		err = syscall.Fstat(fd, &actual)
		if err != syscall.EINTR {
			break
		}
	}
	closeErr := syscall.Close(fd)
	if err != nil || closeErr != nil || uint64(actual.Dev) != expected.Device || actual.Ino != expected.Inode {
		return errors.Join(err, closeErr, errors.New("Linux process changed its retained executable or namespace"))
	}
	return nil
}

func ReadBootID() (string, error) {
	file, err := os.Open("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	filesystemErr := checkProcFilesystem(file)
	var boot [38]byte
	body, readErr := readProcessText(file, boot[:], 37)
	closeErr := file.Close()
	if filesystemErr != nil || readErr != nil || closeErr != nil || len(body) != 37 || body[36] != '\n' || !ValidBootID(string(body[:36])) {
		return "", errors.Join(filesystemErr, readErr, closeErr, errors.New("Linux process lost its bounded kernel boot identity"))
	}
	return string(body[:36]), nil
}

func statusIdentity(body []byte, processID, procProcessID, parentID int) error {
	if len(body) == 0 || len(body) > 65536 {
		return errors.New("Linux process status exceeds its native bound")
	}
	// Inspect a fresh status record on every observation. Slices into the
	// witness's scratch page are used only within this call.
	const (
		pid = 1 << iota
		tgid
		ppid
		nspid
		nstgid
		uid
		gid
	)
	seen := 0
	for line := range bytes.SplitSeq(body, []byte{'\n'}) {
		key, values, ok := bytes.Cut(line, []byte{':'})
		if !ok {
			continue
		}
		var bit int
		switch string(key) {
		case "Pid":
			bit = pid
		case "Tgid":
			bit = tgid
		case "PPid":
			bit = ppid
		case "NSpid":
			bit = nspid
		case "NStgid":
			bit = nstgid
		case "Uid":
			bit = uid
		case "Gid":
			bit = gid
		default:
			continue
		}
		if seen&bit != 0 {
			return errors.New("Linux process status repeated a native identity field")
		}
		seen |= bit
		var first, last, count int
		for field := range bytes.FieldsSeq(values) {
			value, valid := taskDecimal(field, 31)
			if !valid || count == 32 {
				return errors.New("Linux process has an invalid native identity value")
			}
			if count == 0 {
				first = int(value)
			}
			count++
			last = int(value)
			switch bit {
			case uid, gid:
				if value != 0 {
					return errors.New("Linux process lost its complete privileged credentials")
				}
			case nspid, nstgid:
				if value == 0 {
					return errors.New("Linux process has an invalid native namespace PID")
				}
			}
		}
		switch bit {
		case uid, gid:
			if count != 4 {
				return errors.New("Linux process lost its complete privileged credentials")
			}
		case nspid, nstgid:
			if count == 0 || first != procProcessID || last != processID {
				return errors.New("Linux process changed its native PID namespace mapping")
			}
		default:
			expected := procProcessID
			if bit == ppid {
				expected = parentID
			}
			if count != 1 || first != expected {
				return errors.New("Linux process stat/status disagree about the original task")
			}
		}
	}
	if seen != pid|tgid|ppid|nspid|nstgid|uid|gid {
		return errors.New("Linux process status omitted a required native identity")
	}
	return nil
}

func (w *Witness) read(processID int) (Observation, error) {
	info, err := w.directory.Stat()
	identity, identityErr := objectOf(info)
	if err != nil || identityErr != nil || identity != w.directoryIdentity || !info.IsDir() || identity.UID != 0 || identity.GID != 0 {
		return Observation{}, errors.Join(err, identityErr, errors.New("Linux process lost its retained native task directory"))
	}
	if w.fdinfo != nil {
		info, err := w.fdinfo.Stat()
		identity, identityErr := objectOf(info)
		if err != nil || identityErr != nil || identity != w.fdinfoIdentity || !info.IsDir() {
			return Observation{}, errors.Join(err, identityErr, errors.New("Linux process lost its original retained fdinfo directory"))
		}
	}
	scratch := w.scratch[:]
	defer clear(scratch)
	beforeRaw, err := w.text("stat", 8192, scratch[:])
	if err != nil {
		return Observation{}, err
	}
	before, err := ParseStat(beforeRaw)
	if err != nil || before.State == 'Z' || before.State == 'X' || before.State == 'x' {
		return Observation{}, errors.Join(err, errors.New("Linux process is no longer a live native task"))
	}
	status, err := w.text("status", 65536, scratch[:])
	if err != nil {
		return Observation{}, err
	}
	if err := statusIdentity(status, processID, before.ProcessID, before.ParentID); err != nil {
		return Observation{}, err
	}
	boot, err := ReadBootID()
	if err != nil {
		return Observation{}, err
	}
	observation := Observation{BootID: boot, ProcessID: processID, ProcProcessID: before.ProcessID, ProcParentID: before.ParentID, StartTicks: before.Start}
	for _, native := range []struct {
		name string
		file *os.File
		out  *Object
	}{{"exe", w.image, &observation.Image}, {"ns/net", w.network, &observation.NetworkNamespace}, {"ns/pid", w.namespace, &observation.PIDNamespace}} {
		original, err := native.file.Stat()
		if err != nil {
			return Observation{}, err
		}
		*native.out, err = objectOf(original)
		if err != nil {
			return Observation{}, err
		}
		if err := w.sameTaskObject(native.name, *native.out); err != nil {
			return Observation{}, err
		}
		if native.name == "exe" {
			st, ok := original.Sys().(*syscall.Stat_t)
			if w.sealedImage != nil {
				if err := w.sealedImage.Current(); err != nil || !ok || st.Nlink != 0 || *native.out != w.sealedImage.identity || original.Size() != w.sealedImage.size {
					return Observation{}, errors.Join(err, errors.New("Linux child executable differs from its original sealed image"))
				}
			} else if !ok || st.Nlink != 1 {
				return Observation{}, errors.New("Linux process executable lost its sole protected directory entry")
			}
		}
	}
	afterRaw, err := w.text("stat", 8192, scratch[:])
	if err != nil {
		return Observation{}, err
	}
	after, err := ParseStat(afterRaw)
	if err != nil || before.ProcessID != after.ProcessID || before.ParentID != after.ParentID || before.Start != after.Start || after.State == 'Z' || after.State == 'X' || after.State == 'x' {
		return Observation{}, errors.Join(err, errors.New("Linux process changed its native birth during readback"))
	}
	return observation, observation.Validate()
}

func (w *Witness) enter(ctx context.Context) error {
	if w == nil || ctx == nil || w.gate == nil {
		return errors.New("Linux process witness has no captured owner")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-w.gate:
		return nil
	}
}

func (w *Witness) current(ctx context.Context) (Observation, error) {
	if !w.complete || w.revoked || w.closed {
		return Observation{}, errors.New("Linux process witness is incomplete or retired")
	}
	if err := ctx.Err(); err != nil {
		return Observation{}, err
	}
	actual, err := w.read(w.observation.ProcessID)
	if err != nil || actual != w.observation {
		w.revoked = true
		return Observation{}, errors.Join(err, errors.New("Linux process witness cannot revive a replaced native identity"))
	}
	return actual, ctx.Err()
}

func (w *Witness) Current(ctx context.Context) (Observation, error) {
	if err := w.enter(ctx); err != nil {
		return Observation{}, err
	}
	defer func() { w.gate <- struct{}{} }()
	return w.current(ctx)
}

func (w *Witness) DuplicateDirectory(ctx context.Context) (*os.File, error) {
	if err := w.enter(ctx); err != nil {
		return nil, err
	}
	defer func() { w.gate <- struct{}{} }()
	if _, err := w.current(ctx); err != nil {
		return nil, err
	}
	return duplicateFile(ctx, w.directory, "original-linux-process-directory")
}

func (w *Witness) duplicateFDInfo(ctx context.Context) (*os.File, error) {
	if err := w.enter(ctx); err != nil {
		return nil, err
	}
	defer func() { w.gate <- struct{}{} }()
	if _, err := w.current(ctx); err != nil {
		return nil, err
	}
	if w.observation.ProcessID != os.Getpid() || w.fdinfo == nil {
		return nil, errors.New("Linux child pidfd readback requires the original creator's native fdinfo directory")
	}
	return duplicateFile(ctx, w.fdinfo, "original-linux-parent-fdinfo-directory")
}

func duplicateFile(ctx context.Context, file *os.File, name string) (*os.File, error) {
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	var fd uintptr
	var nativeErr syscall.Errno
	err = raw.Control(func(original uintptr) {
		fd, _, nativeErr = syscall.Syscall(syscall.SYS_FCNTL, original, syscall.F_DUPFD_CLOEXEC, 0)
	})
	if err != nil || nativeErr != 0 {
		if nativeErr != 0 {
			return nil, errors.Join(err, nativeErr)
		}
		return nil, err
	}
	return os.NewFile(fd, name), ctx.Err()
}

func (w *Witness) Close(ctx context.Context) error {
	if w == nil {
		return nil
	}
	if err := w.enter(ctx); err != nil {
		return err
	}
	defer func() { w.gate <- struct{}{} }()
	w.revoked = true
	for _, file := range []**os.File{&w.image, &w.network, &w.namespace, &w.fdinfo, &w.directory} {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if *file != nil {
			if err := (*file).Close(); err != nil && !errors.Is(err, os.ErrClosed) {
				w.closeErr = errors.Join(w.closeErr, err)
				return err
			}
			*file = nil
		}
	}
	if w.closeErr != nil {
		return w.closeErr
	}
	w.closed = true
	return nil
}
