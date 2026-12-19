// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package neuronhub

import (
	"os"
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

// acceptNeuronConnection blocks until the next connection on the listener,
// or until wakeFD (from newReattachWake) is signalled, which ends the wait
// with os.ErrClosed. The inherited listener may be blocking or not; its flags
// are shared with the Neuron's copy, so wait for it with poll rather than
// change them, and accept only once poll reports a connection.
func acceptNeuronConnection(listenerFD int, wakeFD int) (int, error) {
	for {
		listenerReady, woken, err := waitReadable(listenerFD, wakeFD)
		if err != nil {
			return -1, err
		}
		if woken {
			return -1, os.ErrClosed
		}
		if !listenerReady {
			continue
		}
		fd, _, err := syscall.Accept4(listenerFD, syscall.SOCK_CLOEXEC)
		switch err {
		case nil:
			return fd, nil
		case syscall.EINTR, syscall.ECONNABORTED, syscall.EAGAIN:
			continue
		default:
			return -1, err
		}
	}
}

// newReattachWake returns an eventfd that signalReattachWake makes readable,
// so Close can end a Reattach blocked in acceptNeuronConnection.
func newReattachWake() (int, error) {
	fd, _, errno := syscall.Syscall(syscall.SYS_EVENTFD2, 0, uintptr(syscall.O_CLOEXEC|syscall.O_NONBLOCK), 0)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

func signalReattachWake(fd int) {
	one := [8]byte{1}
	_, _ = syscall.Write(fd, one[:])
}

type pollFD struct {
	fd      int32
	events  int16
	revents int16
}

const pollIn = 0x1

// waitReadable waits until the listener has a connection or wakeFD (when
// non-negative) is signalled. Error and hang-up conditions on the listener
// count as ready, so the accept reports them.
func waitReadable(listenerFD int, wakeFD int) (listenerReady bool, woken bool, err error) {
	descriptors := [2]pollFD{{fd: int32(listenerFD), events: pollIn}, {fd: int32(wakeFD), events: pollIn}}
	count := uintptr(1)
	if wakeFD >= 0 {
		count = 2
	}
	for {
		_, _, errno := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&descriptors[0])), count, 0, 0, 0, 0)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return false, false, errno
		}
		return descriptors[0].revents != 0, count == 2 && descriptors[1].revents != 0, nil
	}
}
