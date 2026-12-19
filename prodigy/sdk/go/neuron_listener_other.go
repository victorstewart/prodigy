// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package neuronhub

import (
	"syscall"
)

// Prodigy containers run on Linux; elsewhere a listener cannot be proven.
func validNeuronListenerFD(int) bool {
	return false
}

func acceptNeuronConnection(int, int) (int, error) {
	return -1, syscall.ENOTSUP
}

func newReattachWake() (int, error) {
	return -1, syscall.ENOTSUP
}

func signalReattachWake(int) {}
