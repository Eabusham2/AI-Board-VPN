package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/forwardproxy"
	"github.com/sagernet/sing/common/uot"
)

// Run go test . in the pinned work directory produced by build-naive-caddy.py.
// A UDP CONNECT with no response must not keep Caddy alive after the client
// closes its request or cancels while the first packet is incomplete.
func TestNaiveUDPSessionEnds(t *testing.T) {
	for _, major := range []int{2, 3} {
		for _, host := range []string{uot.LegacyMagicAddress, uot.MagicAddress} {
			for _, abort := range []bool{false, true} {
				t.Run(strconv.Itoa(major)+"/"+host+"/cancel="+strconv.FormatBool(abort), func(t *testing.T) {
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					in, out := io.Pipe()
					defer in.Close()
					defer out.Close()
					r := (&http.Request{
						Method: http.MethodConnect, URL: &url.URL{Host: host + ":443"},
						Host: host + ":443", ProtoMajor: major, Header: make(http.Header), Body: in,
					}).WithContext(context.WithValue(ctx, caddy.ReplacerCtxKey, caddy.NewReplacer()))
					w := httptest.NewRecorder()
					done := make(chan error, 1)
					go func() { done <- new(forwardproxy.Handler).ServeHTTP(w, r, nil) }()
					if abort {
						// Read one byte, then hang waiting for the rest of a frame.
						wrote := make(chan error, 1)
						go func() { _, err := out.Write([]byte{1}); wrote <- err }()
						select {
						case err := <-wrote:
							if err != nil {
								t.Fatal(err)
							}
						case <-time.After(2 * time.Second):
							t.Fatal("upload did not start")
						}
						cancel()
					} else {
						out.Close()
					}
					select {
					case <-done:
						if !w.Flushed || w.Code != http.StatusOK {
							t.Fatal("UDP CONNECT did not start")
						}
					case <-time.After(2 * time.Second):
						t.Fatal("UDP CONNECT blocked after request ended")
					}
				})
			}
		}
	}
}
