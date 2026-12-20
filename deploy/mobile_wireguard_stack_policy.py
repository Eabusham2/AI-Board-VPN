"""Drain the original pinned WG/AWG userspace link before gVisor teardown."""
from pathlib import Path
import hashlib
import subprocess

ROOT=Path(__file__).resolve().parents[1]
PIN='1ac1a339cb1223e9c70eae14c44411c75033c02d'
SOURCE_SHA='3321ef8f0dd2a0800d13a0e7f5d7977d3179577d'
REPLACEMENTS=[
 ('\tdispatcher     stack.NetworkDispatcher','\tdispatcherAccess sync.RWMutex\n\tdispatcher     stack.NetworkDispatcher'),
 ('func (w *stackDevice) Write(bufs [][]byte, offset int) (count int, err error) {',
  '''func (w *stackDevice) Write(bufs [][]byte, offset int) (count int, err error) {
	// Retain this exact dispatcher through delivery. Close drains it before
	// entering the stack lock; a late decrypted packet cannot attach anew.
	w.dispatcherAccess.RLock()
	defer w.dispatcherAccess.RUnlock()
	select {
	case <-w.done:
		return 0, os.ErrClosed
	default:
	}
	if w.dispatcher == nil {
		return 0, os.ErrClosed
	}'''),
 ('\t\tclose(w.done)\n\t\tclose(w.events)',
  '''\t\tclose(w.done)
		// Delivery can acquire the gVisor stack lock. Drain before Stack.Wait
		// takes that lock and calls Attach(nil), never while holding it.
		(*wireEndpoint)(w).Attach(nil)
		close(w.events)'''),
 ('''func (ep *wireEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	ep.dispatcher = dispatcher
}

func (ep *wireEndpoint) IsAttached() bool {
	return ep.dispatcher != nil
}''',
  '''func (ep *wireEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	ep.dispatcherAccess.Lock()
	defer ep.dispatcherAccess.Unlock()
	select {
	case <-ep.done:
		dispatcher = nil
	default:
	}
	ep.dispatcher = dispatcher
}

func (ep *wireEndpoint) IsAttached() bool {
	ep.dispatcherAccess.RLock()
	defer ep.dispatcherAccess.RUnlock()
	return ep.dispatcher != nil
}''')]

BATCH_EDITS = [
 ('''type stackDevice struct {''',
  '''type stackDevice struct {
	readyPackets bool'''),
 ('''tunDevice := &stackDevice{''',
  '''tunDevice := &stackDevice{
		readyPackets: options.Context != nil && options.Context.Value(routerVPNReadyKey{}) == true,'''),
 ('''func (w *stackDevice) Read(bufs [][]byte, sizes []int, offset int) (count int, err error) {
	select {
	case packet, ok := <-w.outbound:
		if !ok {
			return 0, os.ErrClosed
		}
		defer packet.DecRef()
		var copyN int
		/*rangeIterate(packet.Data().AsRange(), func(view *buffer.View) {
			copyN += copy(bufs[0][offset+copyN:], view.AsSlice())
		})*/
		for _, view := range packet.AsSlices() {
			copyN += copy(bufs[0][offset+copyN:], view)
		}
		sizes[0] = copyN
		return 1, nil
	case packet := <-w.packetOutbound:
		defer packet.Release()
		sizes[0] = copy(bufs[0][offset:], packet.Bytes())
		return 1, nil
	case <-w.done:
		return 0, os.ErrClosed
	}
}

''',
  '''// The desktop constructor sets this hint only for a validated packet
// endpoint over an authenticated, fixed UDP-over-stream association.
type routerVPNReadyKey struct{}

func RouterVPNWithReadyPackets(ctx context.Context) context.Context {
	return context.WithValue(ctx, routerVPNReadyKey{}, true)
}

func (w *stackDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	limit := min(w.BatchSize(), len(bufs), len(sizes))
	if limit == 0 || offset < 0 {
		return 0, os.ErrInvalid
	}
	for i := 0; i < limit; i++ {
		if offset > len(bufs[i]) {
			return 0, os.ErrInvalid
		}
	}
	for i := 0; i < limit; i++ {
		var packet *stack.PacketBuffer
		var body *buf.Buffer
		select {
		case <-w.done:
			return i, os.ErrClosed
		default:
		}
		if i == 0 {
			select {
			case <-w.done:
				return 0, os.ErrClosed
			case packet = <-w.outbound:
			case body = <-w.packetOutbound:
			}
		} else {
			// No fill timer. Return the prefix as soon as both queues empty.
			select {
			case packet = <-w.outbound:
			case body = <-w.packetOutbound:
			default:
				return i, nil
			}
		}
		dst := bufs[i][offset:]
		switch {
		case packet != nil:
			n := 0
			for _, part := range packet.AsSlices() {
				if len(part) > len(dst)-n {
					packet.DecRef()
					return i, os.ErrInvalid
				}
				n += copy(dst[n:], part)
			}
			sizes[i] = n
			packet.DecRef()
		case body != nil:
			if body.Len() > len(dst) {
				body.Release()
				return i, os.ErrInvalid
			}
			sizes[i] = copy(dst, body.Bytes())
			body.Release()
		default:
			return i, os.ErrClosed
		}
	}
	return limit, nil
}

'''),
 ('''func (w *stackDevice) BatchSize() int {
	return 1
}''',
  '''func (w *stackDevice) BatchSize() int {
	if w.readyPackets {
		return 8
	}
	return 1
}'''),
]

# The previous complete projection drained four ready packets at a time.
# Accept it as an upgrade input while still refusing any partial projection.
PREVIOUS_SIZE = BATCH_EDITS[-1][1].replace('return 8', 'return 4', 1)


# A single native Box may own several packet endpoints. Preserve the two
# previous complete projections for upgrades, then bind only the selected
# endpoint handlers to the new batch reader.
OWNER_EDITS = [
 ('options.Context != nil && options.Context.Value(routerVPNReadyKey{}) == true',
  'routerVPNReadyForHandler(options)'),
 ('''type routerVPNReadyKey struct{}

func RouterVPNWithReadyPackets(ctx context.Context) context.Context {
	return context.WithValue(ctx, routerVPNReadyKey{}, true)
}''',
  '''type routerVPNReadyKey string

func RouterVPNWithReadyPackets(ctx context.Context, owners ...string) context.Context {
	for _, tag := range owners {
		if tag != "" {
			ctx = context.WithValue(ctx, routerVPNReadyKey(tag), true)
		}
	}
	return ctx
}

func routerVPNReadyForHandler(options DeviceOptions) bool {
	owner, ok := options.Handler.(interface{ Tag() string })
	if !ok || options.Context == nil || options.System {
		return false
	}
	tag := owner.Tag()
	return tag != "" && options.Context.Value(routerVPNReadyKey(tag)) == true
}'''),
]


def blobsha(data):return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
def inputs():return [Path(__file__).resolve()]
def patch(source):
 original=source
 for old,new in reversed(OWNER_EDITS):
  if original.count(new)==1:original=original.replace(new,old,1)
 if original.count(PREVIOUS_SIZE)==1:original=original.replace(PREVIOUS_SIZE,BATCH_EDITS[-1][0],1)
 for old,new in reversed(REPLACEMENTS + BATCH_EDITS):
  if original.count(new)==1:original=original.replace(new,old,1)
 if blobsha(original.encode())!=SOURCE_SHA or any(original.count(old)!=1 for old,new in REPLACEMENTS + BATCH_EDITS):raise ValueError('Pinned WireGuard stack changed; delivery drain refused')
 fixed=original
 for old,new in REPLACEMENTS:fixed=fixed.replace(old,new,1)
 prior=fixed
 for old,new in BATCH_EDITS:fixed=fixed.replace(old,new,1)
 previous_full=fixed.replace(BATCH_EDITS[-1][1], PREVIOUS_SIZE, 1)
 scoped=fixed
 for old,new in OWNER_EDITS:
  if scoped.count(old)!=1:raise ValueError('Missing WireGuard endpoint selection')
  scoped=scoped.replace(old,new,1)
 if source not in (original,prior,previous_full,fixed,scoped):raise ValueError('Partial WireGuard stack delivery drain')
 return scoped

def prepare(vendor):
 vendor=Path(vendor).resolve(strict=True)
 if subprocess.check_output(['git','-C',str(vendor),'rev-parse','HEAD'],text=True).strip()!=PIN:raise ValueError('WireGuard stack drain requires the exact core pin')
 source=vendor/'transport/wireguard/device_stack.go'
 for p in (source,):
  if p.is_symlink() or not p.resolve().is_relative_to(vendor):raise ValueError('Unsafe WireGuard stack drain target')
 fixed=patch(source.read_text())
 source.write_text(fixed)
 print('Verified native WG/AWG link drains before gVisor stack teardown')

def verify(vendor):
 vendor=Path(vendor).resolve(strict=True);source=vendor/'transport/wireguard/device_stack.go'
 if source.is_symlink() or source.read_text()!=patch(source.read_text()):raise ValueError('Changed native WireGuard stack drain projection')
