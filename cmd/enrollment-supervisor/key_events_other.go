//go:build !linux

package main

func watchRosenpassOutputs() (func(string), <-chan struct{}, func()) { return nil, nil, func() {} }
