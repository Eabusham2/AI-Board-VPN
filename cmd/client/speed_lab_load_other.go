//go:build !linux || android

package main

import (
	"context"
	"net/http"
)

const speedLabWideDownloads = false

type speedLabLoad struct{}

func speedLabBulkContext(ctx context.Context, _ *http.Client) (context.Context, *speedLabLoad) {
	return ctx, nil
}
func (*speedLabLoad) sample() bool                { return false }
func (*speedLabLoad) result() *speedLabLocalStats { return nil }
