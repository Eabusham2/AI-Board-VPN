//go:build darwin && !ios

package mobilemultihop

import (
	"bufio"
	"net/http"
	"strings"
	"sync"
	"time"

	"context"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
)

func TestTransportFailureKinds(t *testing.T) {
	for _, v := range []struct {
		err  error
		want string
	}{
		{nil, ""}, {context.Canceled, "cancelled"}, {os.ErrDeadlineExceeded, "timeout"},
		{io.EOF, "partial"}, {io.ErrUnexpectedEOF, "partial"}, {net.ErrClosed, "closed"},
		{fmt.Errorf("private-address: %w", syscall.ECONNRESET), "reset"},
		{syscall.EPIPE, "broken-pipe"}, {syscall.ENOBUFS, "buffer"}, {io.ErrNoProgress, "no-data"},
		{errTransportResponse, "response"}, {errTransportDigest, "integrity"},
		{fmt.Errorf("endpoint and credentials do not belong here"), "transport"},
	} {
		if s := transportFailureKind(v.err); s != v.want {
			t.Fatalf("coded error %q want %q", s, v.want)
		}
	}
}

func TestLastRequestInitiatesPeerClose(t *testing.T) {
	c, p := net.Pipe()
	defer c.Close()
	defer p.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	p.SetDeadline(time.Now().Add(time.Second))
	s := transportSession{Conn: c, reader: bufio.NewReader(c), host: "127.0.0.1", nonce: "test"}
	closed := make(chan bool, 1)
	go func() {
		req, e := http.ReadRequest(bufio.NewReader(p))
		closed <- e == nil && req.Close && req.URL.RequestURI() == "/healthz?complete"
		_, _ = io.WriteString(p, "HTTP/1.1 200 OK\r\nX-AI-Board-Benchmark: test\r\nContent-Length: 5\r\n\r\nready")
		_ = p.Close()
	}()
	if _, e := s.probe("/healthz?complete"); e != nil {
		t.Fatal(e)
	}
	if !<-closed {
		t.Error("peer asked to stay live after authenticated completion")
	}
}

func TestLastRequestWaitsForFinAndRejectsExtraData(t *testing.T) {
	for _, suffix := range []string{"", "x"} {
		c, p := net.Pipe()
		s := transportSession{Conn: c, reader: bufio.NewReader(c), host: "127.0.0.1", nonce: "test"}
		var wait sync.WaitGroup
		wait.Add(1)
		stop := make(chan struct{})
		sent := make(chan struct{})
		go func() {
			defer wait.Done()
			defer p.Close()
			p.SetDeadline(time.Now().Add(2 * time.Second))
			req, e := http.ReadRequest(bufio.NewReader(p))
			if e != nil || !req.Close {
				t.Error("missing peer retirement request")
			}
			_, _ = io.WriteString(p, "HTTP/1.1 200 OK\r\nX-AI-Board-Benchmark: test\r\nContent-Length: 5\r\nConnection: close\r\n\r\nready"+suffix)
			close(sent)
			<-stop
		}()
		result := make(chan error, 1)
		go func() { result <- s.finish() }()
		select {
		case <-sent:
		case <-time.After(3 * time.Second):
			close(stop)
			t.Fatal("no response")
		}
		if suffix == "" {
			select {
			case <-result:
				close(stop)
				t.Fatal("released before peer shutdown")
			case <-time.After(5 * time.Millisecond):
			}
		}
		close(stop)
		if e := <-result; (e == nil) != (suffix == "") {
			t.Fatal("incorrect retirement", e)
		}
		c.Close()
		wait.Wait()
	}
}
func TestLastRequestCannotAcceptEarlyClose(t *testing.T) {
	c, p := net.Pipe()
	defer c.Close()
	s := transportSession{Conn: c, reader: bufio.NewReader(c), host: "127.0.0.1", nonce: "test"}
	go func() {
		defer p.Close()
		r, e := http.ReadRequest(bufio.NewReader(p))
		if e != nil || r.Close {
			return
		}
		_, _ = io.Copy(p, strings.NewReader("HTTP/1.1 200 OK\r\nX-AI-Board-Benchmark: test\r\nContent-Length: 5\r\nConnection: close\r\n\r\nready"))
	}()
	if _, e := s.health(); e == nil {
		t.Fatal("accepted early close")
	}
}
