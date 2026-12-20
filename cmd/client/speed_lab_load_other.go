//go:build (!linux || android) && (!darwin || ios)

package main

import (
	"context"
	"net/http"
	"runtime"
)

const speedLabWideDownloads = runtime.GOOS == "windows"

type speedLabLoad struct{}

func speedLabBulkContext(ctx context.Context, client *http.Client) (context.Context, *speedLabLoad) {
	if runtime.GOOS == "windows" {
		useSpeedLabBulkSockets(client)
	}
	return ctx, nil
}
func (*speedLabLoad) sample() bool                { return false }
func (*speedLabLoad) result() *speedLabLocalStats { return nil }
