// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package neuronhub

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// neuronListener binds a listening unix stream socket, as the Neuron hands a
// container through PRODIGY_NEURON_LISTENER_FD, and names it in the
// environment for the test.
func neuronListener(t *testing.T) (int, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "neuron.sock")
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if err := syscall.Listen(fd, 4); err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Setenv("PRODIGY_NEURON_LISTENER_FD", strconv.Itoa(fd))
	return fd, path
}

func neuronSocketpair(t *testing.T) (container int, peer int) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	return fds[0], fds[1]
}

func readExactly(t *testing.T, reader io.Reader, want []byte, what string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatalf("read %s: %v", what, err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s = %x, want %x", what, got, want)
	}
}

// The frames a re-attached Neuron must receive after SignalReady and
// SignalRuntimeReady: healthy with the declaration, then runtimeReady.
func latchedReplay(t *testing.T, hub *NeuronHub) []byte {
	t.Helper()
	frames, err := hub.ReadyFrames()
	if err != nil {
		t.Fatalf("ready frames: %v", err)
	}
	var replay []byte
	for _, frame := range frames {
		replay = append(replay, BuildMessageFrame(frame.Topic, frame.Payload)...)
	}
	return append(replay, BuildRuntimeReadyFrame()...)
}

func TestNeuronListenerFDFromEnvironment(t *testing.T) {
	t.Setenv("PRODIGY_NEURON_LISTENER_FD", "")
	if fd, err := NeuronListenerFDFromEnvironment(); fd != -1 || err != nil {
		t.Fatalf("unset listener = %d, %v", fd, err)
	}

	for _, text := range []string{"abc", "+3", "-1", "99999999999"} {
		t.Setenv("PRODIGY_NEURON_LISTENER_FD", text)
		if _, err := NeuronListenerFDFromEnvironment(); err == nil {
			t.Fatalf("accepted listener %q", text)
		}
	}

	file, err := os.CreateTemp(t.TempDir(), "not-a-socket")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	defer file.Close()
	t.Setenv("PRODIGY_NEURON_LISTENER_FD", strconv.Itoa(int(file.Fd())))
	if _, err := NeuronListenerFDFromEnvironment(); err == nil {
		t.Fatal("accepted a regular file as the listener")
	}

	container, peer := neuronSocketpair(t)
	defer syscall.Close(peer)
	defer syscall.Close(container)
	t.Setenv("PRODIGY_NEURON_LISTENER_FD", strconv.Itoa(peer))
	if _, err := NeuronListenerFDFromEnvironment(); err == nil {
		t.Fatal("accepted a connected socket as the listener")
	}
	// A hub fails closed on an invalid listener, as the native hub does.
	if _, err := NewNeuronHubFromParameters(DispatchBase{}, ContainerParameters{NeuronFD: int32(container)}); err == nil {
		t.Fatal("hub accepted an invalid PRODIGY_NEURON_LISTENER_FD")
	}

	listener, _ := neuronListener(t)
	if fd, err := NeuronListenerFDFromEnvironment(); fd != listener || err != nil {
		t.Fatalf("listener = %d, %v; want %d", fd, err, listener)
	}
}

// After a Neuron restart the old stream ends and the new Neuron connects to
// the listener. Run must accept it, replay ready and runtimeReady, and keep
// reading; stop ends Run.
func TestRunReattachesAfterNeuronRestart(t *testing.T) {
	_, path := neuronListener(t)
	container, peer := neuronSocketpair(t)
	hub, err := NewNeuronHubFromParameters(DispatchBase{}, ContainerParameters{NeuronFD: int32(container)})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	defer hub.Close()
	if err := hub.SignalReady(); err != nil {
		t.Fatalf("ready: %v", err)
	}
	if err := hub.SignalRuntimeReady(); err != nil {
		t.Fatalf("runtime ready: %v", err)
	}
	replay := latchedReplay(t, hub)
	readExactly(t, fdReader(peer), replay, "first connection")

	done := make(chan error, 1)
	go func() { done <- hub.Run() }()

	// The Neuron restarts: its end of the stream closes.
	_ = syscall.Close(peer)
	neuron, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	defer neuron.Close()
	_ = neuron.SetDeadline(time.Now().Add(10 * time.Second))
	readExactly(t, neuron, replay, "re-attached replay")

	if _, err := neuron.Write(BuildMessageFrame(ContainerTopicPing, nil)); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	readExactly(t, neuron, BuildMessageFrame(ContainerTopicPing, nil), "ping reply")

	if _, err := neuron.Write(BuildMessageFrame(ContainerTopicStop, nil)); err != nil {
		t.Fatalf("write stop: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run at stop = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not end at stop")
	}
}

// Without a listener the end of the stream still ends Run.
func TestRunWithoutListenerEndsAtEOF(t *testing.T) {
	t.Setenv("PRODIGY_NEURON_LISTENER_FD", "")
	container, peer := neuronSocketpair(t)
	hub, err := NewNeuronHubFromParameters(DispatchBase{}, ContainerParameters{NeuronFD: int32(container)})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	defer hub.Close()
	_ = syscall.Close(peer)
	if err := hub.Run(); !errors.Is(err, io.EOF) {
		t.Fatalf("run = %v, want EOF", err)
	}
	if err := hub.Reattach(); !errors.Is(err, ErrNoNeuronListener) {
		t.Fatalf("reattach = %v, want ErrNoNeuronListener", err)
	}
}

// A caller driving RunOnce re-attaches explicitly. While the Neuron is gone a
// send is dropped, not failed, and the readiness signalled meanwhile reaches
// the new Neuron.
func TestReattachReplaysReadinessSignalledWhileDisconnected(t *testing.T) {
	_, path := neuronListener(t)
	container, peer := neuronSocketpair(t)
	hub, err := NewNeuronHubFromParameters(DispatchBase{}, ContainerParameters{NeuronFD: int32(container)})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	defer hub.Close()
	// The latest fleet notice outlives the connection; the right to report
	// cousin progress does not.
	fleetNotice := fixtureBytes(t, "frame.fleet_clusters.three.bin")
	if _, err := syscall.Write(peer, fleetNotice); err != nil {
		t.Fatalf("write fleet notice: %v", err)
	}
	if err := hub.RunOnce(); err != nil {
		t.Fatalf("run once on the fleet notice: %v", err)
	}
	_ = syscall.Close(peer)
	if err := hub.RunOnce(); !errors.Is(err, io.EOF) {
		t.Fatalf("run once = %v, want EOF", err)
	}
	if err := hub.ReportCousinProgress(sendingProgress); err != nil {
		t.Fatalf("cousin progress while disconnected: %v", err)
	}
	if err := hub.PublishStatistic(MetricPair{Key: 1, Value: 2}); err != nil {
		t.Fatalf("statistic while disconnected: %v", err)
	}
	if err := hub.SignalReady(); err != nil {
		t.Fatalf("ready while disconnected: %v", err)
	}
	if err := hub.SignalRuntimeReady(); err != nil {
		t.Fatalf("runtime ready while disconnected: %v", err)
	}
	if err := hub.ReportCredentialFailing(CredentialKindAPI, "key", 1, ""); err != nil {
		t.Fatalf("credential failing while disconnected: %v", err)
	}
	if err := hub.DeclarePairingHandover(); err != nil {
		t.Fatalf("declare pairing handover while disconnected: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- hub.Reattach() }()
	neuron, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	defer neuron.Close()
	_ = neuron.SetDeadline(time.Now().Add(10 * time.Second))
	if err := <-done; err != nil {
		t.Fatalf("reattach: %v", err)
	}
	readExactly(t, neuron, append(latchedReplay(t, hub), BuildMessageFrame(ContainerTopicPing, nil)...), "replay, then the one capability ping")
	if latest, known := hub.FleetClusters(); !known || latest.LocalTag != 23 {
		t.Fatalf("the fleet notice was lost with the connection: %#v", latest)
	}
	if err := hub.ReportCousinProgress(sendingProgress); err != nil {
		t.Fatalf("cousin progress before the new connection's notice: %v", err)
	}

	if _, err := neuron.Write(BuildMessageFrame(ContainerTopicPing, nil)); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	if err := hub.RunOnce(); err != nil {
		t.Fatalf("run once after reattach: %v", err)
	}
	readExactly(t, neuron, BuildMessageFrame(ContainerTopicPing, nil), "ping reply")

	if _, err := neuron.Write(fixtureBytes(t, "frame.pong.capabilities_handover.bin")); err != nil {
		t.Fatalf("write pong: %v", err)
	}
	if err := hub.RunOnce(); err != nil {
		t.Fatalf("run once on the pong: %v", err)
	}
	report, _ := BuildCredentialFailingFrame(CredentialKindAPI, "key", 1, "")
	readExactly(t, neuron, append(report, fixtureBytes(t, "frame.pairing_handover.declare.bin")...), "credential report, then the declaration")

	if _, err := neuron.Write(fleetNotice); err != nil {
		t.Fatalf("write fleet notice: %v", err)
	}
	if err := hub.RunOnce(); err != nil {
		t.Fatalf("run once on the second fleet notice: %v", err)
	}
	if err := hub.ReportCousinProgress(sendingProgress); err != nil {
		t.Fatalf("cousin progress: %v", err)
	}
	readExactly(t, neuron, fixtureBytes(t, "frame.cousin_progress.sending.bin"), "cousin progress")
}

// The Reactor's reader re-attaches the same way and keeps delivering frames;
// stop is reported once, as its last Neuron event.
func TestReactorReattachesAfterNeuronRestart(t *testing.T) {
	_, path := neuronListener(t)
	container, peer := neuronSocketpair(t)
	reactor := NewReactor[reactorEvent]()
	hub, err := NewNeuronHubFromParameters(replayDispatch{sink: reactor.Sink()}, ContainerParameters{NeuronFD: int32(container)})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	handle, err := reactor.AttachNeuron(hub)
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	if err := handle.SignalRuntimeReady(); err != nil {
		t.Fatalf("runtime ready: %v", err)
	}
	readExactly(t, fdReader(peer), BuildRuntimeReadyFrame(), "runtime ready")

	_ = syscall.Close(peer)
	neuron, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	defer neuron.Close()
	_ = neuron.SetDeadline(time.Now().Add(10 * time.Second))
	readExactly(t, neuron, BuildRuntimeReadyFrame(), "re-attached runtime ready")

	if _, err := neuron.Write(fixtureBytes(t, "frame.subscription_pairing.activate.bin")); err != nil {
		t.Fatalf("write pairing: %v", err)
	}
	if event, err := reactor.Wait(); err != nil || event.App == nil {
		t.Fatalf("pairing after reattach: err=%v event=%+v", err, event)
	}

	if _, err := neuron.Write(BuildMessageFrame(ContainerTopicStop, nil)); err != nil {
		t.Fatalf("write stop: %v", err)
	}
	if event, err := reactor.Wait(); err != nil || event.Neuron == nil || *event.Neuron != NeuronEventShutdown {
		t.Fatalf("shutdown event: err=%v event=%+v", err, event)
	}
	// Shutdown is the last Neuron event: the end of the stream after it is
	// neither re-attached nor reported.
	_ = neuron.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if event, err := reactor.Next(ctx); err != context.DeadlineExceeded {
		t.Fatalf("event after shutdown: err=%v event=%+v", err, event)
	}
	_ = hub.Close()
}

// Close while Reattach waits on the listener must end the wait with an error,
// and a Neuron that connects afterwards must not become the closed hub's
// stream.
func TestCloseDuringReattachEndsTheWaitAndInstallsNothing(t *testing.T) {
	_, path := neuronListener(t)
	container, peer := neuronSocketpair(t)
	hub, err := NewNeuronHubFromParameters(DispatchBase{}, ContainerParameters{NeuronFD: int32(container)})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	_ = syscall.Close(peer)
	if err := hub.RunOnce(); !errors.Is(err, io.EOF) {
		t.Fatalf("run once = %v, want EOF", err)
	}

	done := make(chan error, 1)
	go func() { done <- hub.Reattach() }()
	time.Sleep(100 * time.Millisecond)
	if err := hub.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var reattachErr error
	select {
	case reattachErr = <-done:
	case <-time.After(2 * time.Second):
		t.Error("Reattach still waiting on the listener after Close")
		// Unblock the accept to see what a late Neuron connection does.
		neuron, err := net.Dial("unix", path)
		if err != nil {
			t.Fatalf("dial listener: %v", err)
		}
		defer neuron.Close()
		select {
		case reattachErr = <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("Reattach did not return after a connection")
		}
	}
	if !errors.Is(reattachErr, os.ErrClosed) {
		t.Errorf("reattach after close = %v, want os.ErrClosed", reattachErr)
	}
	if file := hub.currentFile(); file != nil {
		t.Fatalf("closed hub installed a new stream %v", file.Name())
	}
	if err := hub.RunOnce(); err == nil {
		t.Error("closed hub resumed reading")
	}
}
