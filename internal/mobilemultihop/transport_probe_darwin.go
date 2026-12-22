//go:build darwin && !ios

package mobilemultihop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"syscall"
	"time"
)

// TransportDial is supplied by the app's selected native outbound. The probe
// cannot select a destination, add a proxy, or fall back to direct transport.
type TransportDial func(context.Context, string) (net.Conn, error)

type TransportResult struct {
	Component     string    `json:"component,omitempty"`
	OK            bool      `json:"ok"`
	Mode          string    `json:"mode"`
	Phase         string    `json:"phase"`
	Failure       string    `json:"failure,omitempty"`
	FailureKind   string    `json:"failure_kind,omitempty"`
	TUN           bool      `json:"client_tun"`
	Uplink        bool      `json:"used_enrolled_transport"`
	Streams       int       `json:"streams"`
	Seconds       float64   `json:"seconds,omitempty"`
	Bytes         []int64   `json:"stream_bytes,omitempty"`
	Idle          []float64 `json:"idle_ms,omitempty"`
	Loaded        []float64 `json:"loaded_ms,omitempty"`
	Mbps          float64   `json:"mbps,omitempty"`
	LoadedMS      float64   `json:"mean_loaded_ms,omitempty"`
	Sent          int       `json:"udp_sent,omitempty"`
	Received      int       `json:"udp_received,omitempty"`
	Duplicate     int       `json:"udp_duplicate,omitempty"`
	Invalid       int       `json:"udp_invalid,omitempty"`
	SendErrors    int       `json:"udp_send_errors,omitempty"`
	DigestOK      bool      `json:"verified_bodies,omitempty"`
	Authenticated bool      `json:"authenticated,omitempty"`
}

func (r *TransportResult) Fail(stage string) {
	r.OK = false
	r.Failure = stage
}

var (
	errTransportDigest   = errors.New("fixed response did not match")
	errTransportResponse = errors.New("unexpected response metadata")
)

// An explicit lab failure may report a narrow reason, never the underlying
// network error string. Those strings can contain an address or a URL.
func transportFailureKind(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errTransportResponse):
		return "response"
	case errors.Is(err, errTransportDigest):
		return "integrity"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, syscall.EPIPE):
		return "broken-pipe"
	case errors.Is(err, syscall.ENOBUFS):
		return "buffer"
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.ErrClosedPipe):
		return "closed"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return "partial"
	case errors.Is(err, io.ErrNoProgress):
		return "no-data"
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return "timeout"
	}
	return "transport"
}

type transportSession struct {
	net.Conn
	reader      *bufio.Reader
	host, nonce string
}

func (m TransportMeasurement) tlsConfig() (*tls.Config, error) {
	block, rest := pem.Decode([]byte(m.CA))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
		return nil, ErrTransportMeasurement
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.VerifyHostname(m.Host) != nil {
		return nil, ErrTransportMeasurement
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: m.Host, NextProtos: []string{"http/1.1"},
		VerifyConnection: func(c tls.ConnectionState) error {
			if len(c.PeerCertificates) == 0 || !cert.Equal(c.PeerCertificates[0]) {
				return ErrTransportMeasurement
			}
			return nil
		}}, nil
}

func (m TransportMeasurement) connect(ctx context.Context, dial TransportDial, conf *tls.Config) (*transportSession, error) {
	raw, err := dial(ctx, "tcp")
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, conf)
	limit, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	if err = conn.HandshakeContext(limit); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &transportSession{conn, bufio.NewReaderSize(conn, 16384), m.Host, m.Nonce}, nil
}

const transportBodySize = 16 << 20

func (s *transportSession) request(path string, size int64) (*http.Response, error) {
	connection := "keep-alive"
	if path == "/healthz?complete" {
		connection = "close"
	}
	if _, err := fmt.Fprintf(s.Conn, "GET %s HTTP/1.1\r\nHost: %s:18086\r\nAccept-Encoding: identity\r\nConnection: %s\r\n\r\n", path, s.host, connection); err != nil {
		return nil, err
	}
	res, err := http.ReadResponse(s.reader, &http.Request{Method: "GET"})
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK || len(res.Header.Values("X-AI-Board-Benchmark")) != 1 ||
		res.Header.Get("X-AI-Board-Benchmark") != s.nonce || res.ContentLength != size || (res.Close && connection != "close") || len(res.TransferEncoding) != 0 {
		_ = s.Conn.Close()
		_ = res.Body.Close()
		return nil, errTransportResponse
	}
	return res, nil
}

func (s *transportSession) health() (float64, error) {
	return s.probe("/healthz")
}
func (s *transportSession) probe(path string) (float64, error) {
	start := time.Now()
	res, err := s.request(path, 5)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 6))
	elapsed := float64(time.Since(start)) / float64(time.Millisecond)
	if err != nil || string(body) != "ready" {
		return 0, ErrTransportMeasurement
	}
	return elapsed, nil
}

// Finish an already authenticated request before retiring its graph. A
// successful last body alone does not mean that the peer's FIN made it
// back through the tunnel. A failed or incomplete final request remains a
// failure. This is outside the transfer window and takes no socket samples.
func (s *transportSession) finish() error {
	return s.finishBy(time.Now().Add(2 * time.Second))
}

func (s *transportSession) finishBy(deadline time.Time) (err error) {
	if err = s.SetDeadline(deadline); err != nil {
		if !errors.Is(err, os.ErrInvalid) {
			return err
		}
		// The native WebSocket rejects SetDeadline. Bound this final
		// request by retiring its own stream on expiry, including while
		// waiting for EOF. Do not close the shared carrier or start a TLS
		// close-notify exchange after the deadline has expired.
		stream := s.Conn
		if conn, ok := stream.(*tls.Conn); ok {
			stream = conn.NetConn()
		}
		done := make(chan struct{})
		timer := time.AfterFunc(time.Until(deadline), func() {
			defer close(done)
			_ = stream.SetWriteDeadline(deadline)
			_ = stream.Close()
		})
		defer func() {
			if !timer.Stop() {
				<-done
				err = os.ErrDeadlineExceeded
			}
		}()
	}
	if _, err := s.probe("/healthz?complete"); err != nil {
		return err
	}
	_, err = s.reader.ReadByte()
	switch err {
	case io.EOF:
		return nil
	case nil:
		return errTransportResponse
	default:
		return err
	}
}

func (s *transportSession) fixed(i int, buf []byte) (int64, error) {
	res, err := s.request(fmt.Sprintf("/fixed/%d", i), transportBodySize)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	dig := sha256.New()
	n, err := io.CopyBuffer(dig, res.Body, buf)
	if err != nil {
		return n, err
	}
	if n != transportBodySize {
		return n, io.ErrUnexpectedEOF
	}
	if res.Header.Get("X-AI-Board-Body-SHA256") != hex.EncodeToString(dig.Sum(nil)) {
		return n, errTransportDigest
	}
	return n, nil
}

// Only complete, verified responses are used for stability. The speed pass
// instead counts application bytes strictly inside one shared time interval.
// It samples no TCP state, per-packet counters or system metrics.
func (s *transportSession) transfer(begin, end time.Time, stability bool) (int64, error) {
	buf := make([]byte, 64<<10)
	var total int64
	if stability {
		for i := 0; i == 0 || time.Now().Before(end); i++ {
			n, err := s.fixed(i, buf)
			if err != nil {
				return total, err
			}
			total += n
		}
		return total, nil
	}
	res, err := s.request("/throughput", 1<<34)
	if err != nil {
		return 0, err
	}
	defer func() { _ = s.Conn.Close(); _ = res.Body.Close() }()
	for {
		n, err := res.Body.Read(buf)
		now := time.Now()
		if !now.Before(end) {
			if err != nil && !errors.Is(err, net.ErrClosed) {
				return total, err
			}
			break
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
		if !now.Before(begin) {
			total += int64(n)
		}
	}
	if total == 0 {
		return 0, io.ErrNoProgress
	}
	return total, nil
}

func transportWait(ctx context.Context, at time.Time) bool {
	d := time.Until(at)
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (m TransportMeasurement) numbered(ctx context.Context, conn net.Conn, begin, end time.Time, r *TransportResult) bool {
	// Only exact replies to this run's independent random challenges count.
	const count = 64
	var probes [count][64]byte
	for i := range probes {
		n := copy(probes[i][:], "RVAPPUDP1"+m.Nonce)
		binary.BigEndian.PutUint32(probes[i][n:n+4], uint32(i))
		_, _ = rand.Read(probes[i][n+4:])
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for i := range probes {
			if !transportWait(ctx, begin.Add(time.Duration(i)*(end.Sub(begin)-100*time.Millisecond)/count)) {
				return
			}
			n, err := conn.Write(probes[i][:])
			if n == len(probes[i]) && err == nil {
				r.Sent++
			} else {
				r.SendErrors++
			}
		}
	}()
	var seen [count]bool
	var buf [1025]byte
	closeRead := time.AfterFunc(time.Until(end.Add(2*time.Second)), func() { _ = conn.Close() })
	for r.Received < count && ctx.Err() == nil {
		n, err := conn.Read(buf[:])
		if err != nil {
			break
		}
		if n != 64 {
			r.Invalid++
			continue
		}
		i := binary.BigEndian.Uint32(buf[33:37])
		if i >= count || !bytes.Equal(buf[:n], probes[i][:]) {
			r.Invalid++
			continue
		}
		if seen[i] {
			r.Duplicate++
			continue
		}
		seen[i] = true
		r.Received++
	}
	closeRead.Stop()
	<-finished
	return r.Sent == count && r.Received == count && r.Invalid == 0 && r.Duplicate == 0 && r.SendErrors == 0
}

// Measure runs only after the captured native graph has started. All streams
// authenticate the same pinned target before the common load barrier opens.
func (m TransportMeasurement) Measure(parent context.Context, dial TransportDial, r *TransportResult) {
	m.MeasureWithStabilityBoundary(parent, dial, r, nil)
}

// MeasureWithStabilityBoundary can inspect the transport once, after all
// control and data connections have authenticated. It never samples a timed
// rate test. The measurement clock starts after this callback returns.
func (m TransportMeasurement) MeasureWithStabilityBoundary(parent context.Context, dial TransportDial, r *TransportResult, beforeLoad func()) {
	if parent == nil || dial == nil || m.Validate() != nil || m.Phase == "check" {
		r.Fail("input")
		return
	}
	conf, err := m.tlsConfig()
	if err != nil {
		r.Fail("certificate")
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	control, err := m.connect(ctx, dial, conf)
	if err != nil {
		r.Fail("handshake")
		return
	}
	defer control.Close()
	stop := context.AfterFunc(ctx, func() { _ = control.Close() })
	defer stop()
	if _, err = control.health(); err != nil {
		r.Fail("target")
		return
	}
	r.Authenticated = true
	stability := m.Phase == "stability"
	var udp net.Conn
	if stability {
		udp, err = dial(ctx, "udp")
		if err != nil {
			r.Fail("udp-session")
			return
		}
		defer udp.Close()
		defer context.AfterFunc(ctx, func() { _ = udp.Close() })()
	}
	streams := make([]*transportSession, m.Streams)
	for i := range streams {
		s, err := m.connect(ctx, dial, conf)
		if err != nil {
			r.Fail("stream-handshake")
			return
		}
		defer s.Close()
		defer context.AfterFunc(ctx, func() { _ = s.Close() })()
		if _, err = s.health(); err != nil {
			r.Fail("stream-target")
			return
		}
		streams[i] = s
	}
	if stability && beforeLoad != nil {
		beforeLoad()
	}
	if !stability {
		for i := 0; i < 6; i++ {
			ms, err := control.health()
			if err != nil {
				r.Fail("idle")
				return
			}
			r.Idle = append(r.Idle, ms)
		}
	}
	begin := time.Now().Add(250 * time.Millisecond)
	end := begin.Add(time.Duration(m.Seconds) * time.Second)
	r.Bytes = make([]int64, m.Streams)
	// Keep the first error that initiated shutdown. The other transfers
	// and probes can all see a secondary close at the same time.
	var first sync.Once
	var transferErr error
	var loadedSum float64
	var wg sync.WaitGroup
	for i, s := range streams {
		wg.Add(1)
		go func(i int, s *transportSession) {
			defer wg.Done()
			n, err := s.transfer(begin, end, stability)
			r.Bytes[i] = n
			if err != nil {
				first.Do(func() { transferErr = err })
				cancel()
			}
		}(i, s)
	}
	if stability {
		if !m.numbered(ctx, udp, begin, end, r) {
			r.Fail("numbered-udp")
		}
	} else {
		for at := begin.Add(40 * time.Millisecond); at.Before(end.Add(-100 * time.Millisecond)); {
			if !transportWait(ctx, at) {
				break
			}
			ms, err := control.health()
			if err != nil {
				first.Do(func() { r.Fail("loaded"); r.FailureKind = transportFailureKind(err) })
				cancel()
				break
			}
			r.Loaded = append(r.Loaded, ms)
			loadedSum += ms
			at = at.Add(100 * time.Millisecond)
			if at.Before(time.Now()) {
				at = time.Now().Add(20 * time.Millisecond)
			}
		}
	}
	wg.Wait()
	if transferErr != nil {
		r.Fail("transfer")
		r.FailureKind = transportFailureKind(transferErr)
		return
	}
	if r.Failure != "" || ctx.Err() != nil {
		if r.Failure == "" {
			r.Fail("cancelled")
		}
		return
	}
	if stability {
		// Confirm consumption on every existing stream before shutdown.
		// An observation taken on the next request includes ACK completion
		// for the final body even if a close notification arrives late.
		for _, s := range streams {
			if err := s.finish(); err != nil {
				r.Fail("completion")
				r.FailureKind = transportFailureKind(err)
				return
			}
		}
		r.DigestOK = true
	} else {
		if len(r.Loaded) < 5 {
			r.Fail("samples")
			return
		}
		r.Seconds = end.Sub(begin).Seconds()
		r.LoadedMS = loadedSum / float64(len(r.Loaded))
		for _, n := range r.Bytes {
			r.Mbps += float64(n) * 8 / (1e6 * r.Seconds)
		}
	}
	// The existing control stream is the last exchange on the path.
	// A materialized mean and rate require successful completion.
	if err := control.finish(); err != nil {
		r.Fail("completion")
		r.FailureKind = transportFailureKind(err)
		r.Mbps, r.LoadedMS = 0, 0
		return
	}
	r.OK = true
}
