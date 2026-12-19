// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package neuronhub

import (
	"syscall"
	"unsafe"
)

// validNeuronListenerFD reports whether fd is an open, listening AF_UNIX
// stream socket, as the native hub requires of PRODIGY_NEURON_LISTENER_FD.
func validNeuronListenerFD(fd int) bool {
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != 0 {
		return false
	}
	domain, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_DOMAIN)
	if err != nil || domain != syscall.AF_UNIX {
		return false
	}
	socketType, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil || socketType != syscall.SOCK_STREAM {
		return false
	}
	accepting, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
	return err == nil && accepting == 1
}

// acceptNeuronConnection blocks until the next connection on the listener.
// The inherited listener may be non-blocking; its flags are shared with the
// Neuron's copy, so wait for it with poll rather than change them.
func acceptNeuronConnection(listenerFD int) (int, error) {
	for {
		fd, _, err := syscall.Accept4(listenerFD, syscall.SOCK_CLOEXEC)
		switch err {
		case nil:
			return fd, nil
		case syscall.EINTR, syscall.ECONNABORTED:
			continue
		case syscall.EAGAIN:
			if err := waitReadable(listenerFD); err != nil {
				return -1, err
			}
			continue
		default:
			return -1, err
		}
	}
}

type pollFD struct {
	fd      int32
	events  int16
	revents int16
}

const pollIn = 0x1

func waitReadable(fd int) error {
	descriptor := pollFD{fd: int32(fd), events: pollIn}
	for {
		_, _, errno := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&descriptor)), 1, 0, 0, 0, 0)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}
