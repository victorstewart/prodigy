// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

package neuronhub

import (
	"context"
	"errors"
	"io"
	"reflect"
	"runtime"
	"syscall"
	"testing"
	"time"
)

type reactorEvent uint8

const reactorProbeReady reactorEvent = 1

func TestReactorReceivesAppAndNeuronEvents(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	container := fds[0]
	peer := fds[1]
	defer syscall.Close(peer)

	params := ContainerParameters{
		NeuronFD: int32(container),
	}

	hub, err := NewNeuronHubFromParameters(DispatchBase{}, params)
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}

	reactor := NewReactor[reactorEvent]()
	handle, err := reactor.AttachNeuron(hub.WithAutoAcks())
	if err != nil {
		t.Fatalf("attach neuron: %v", err)
	}
	reactor.Once(reactorProbeReady, func() error { return nil })

	event, err := reactor.Wait()
	if err != nil || event.App == nil || *event.App != reactorProbeReady {
		t.Fatalf("unexpected app event: err=%v event=%+v", err, event)
	}

	if err := handle.SignalReady(); err != nil {
		t.Fatalf("ready: %v", err)
	}

	healthy := make([]byte, 16)
	if _, err := syscall.Read(peer, healthy); err != nil {
		t.Fatalf("read healthy: %v", err)
	}
	frame, err := ParseMessageFrame(healthy)
	if err != nil {
		t.Fatalf("parse healthy: %v", err)
	}
	if frame.Topic != ContainerTopicHealthy {
		t.Fatalf("expected healthy, got %v", frame.Topic)
	}
	if declaration, err := DecodeResizeAdoptionDeclaration(frame.Payload); err != nil || declaration.AcknowledgesResize {
		t.Fatalf("ready frame declaration = %+v, %v", declaration, err)
	}

	stop := BuildMessageFrame(ContainerTopicStop, nil)
	if _, err := syscall.Write(peer, stop); err != nil {
		t.Fatalf("write stop: %v", err)
	}

	event, err = reactor.Wait()
	if err != nil || event.Neuron == nil || *event.Neuron != NeuronEventShutdown {
		t.Fatalf("unexpected neuron event: err=%v event=%+v", err, event)
	}

	if err := hub.Close(); err != nil && err != io.EOF {
		t.Fatalf("close hub: %v", err)
	}
}

func TestReactorSinkEmitsAppEvent(t *testing.T) {
	reactor := NewReactor[reactorEvent]()
	reactor.Sink().Emit(reactorProbeReady)

	event, err := reactor.Wait()
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if event.App == nil || *event.App != reactorProbeReady {
		t.Fatalf("unexpected app event: %+v", event)
	}
}

type replayDispatch struct {
	DispatchBase
	sink ReactorSink[reactorEvent]
}

func (dispatch replayDispatch) SubscriptionPairing(*NeuronHub, SubscriptionPairing) {
	dispatch.sink.Emit(reactorProbeReady)
}

// The Neuron replays every startup pairing as a live frame right after
// connect, while the application seeds the same pairings from its startup
// parameters before it starts to consume events. Neither side may block the
// other however many events are queued.
func TestReactorDoesNotDeadlockWhenManyEventsQueueBeforeConsumption(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	peer := fds[1]
	defer syscall.Close(peer)

	const replayed = 64
	frame := fixtureBytes(t, "frame.subscription_pairing.activate.bin")
	var replay []byte
	for index := 0; index < replayed; index++ {
		replay = append(replay, frame...)
	}
	if _, err := syscall.Write(peer, replay); err != nil {
		t.Fatalf("write replay: %v", err)
	}

	reactor := NewReactor[reactorEvent]()
	hub, err := NewNeuronHubFromParameters(replayDispatch{sink: reactor.Sink()}, ContainerParameters{NeuronFD: int32(fds[0])})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	defer hub.Close()
	if _, err := reactor.AttachNeuron(hub); err != nil {
		t.Fatalf("attach neuron: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		// Give the reader time to fill any bounded queue first.
		time.Sleep(100 * time.Millisecond)
		sink := reactor.Sink()
		for index := 0; index < replayed; index++ {
			sink.Emit(reactorProbeReady)
		}
		for index := 0; index < 2*replayed; index++ {
			event, err := reactor.Wait()
			if err != nil {
				done <- err
				return
			}
			if event.App == nil {
				index--
			}
		}
		done <- nil
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("consume: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("reactor deadlocked with queued events")
	}
}

// The Brain pairs a container only after its runtimeReady frame, so the
// reactor handle must offer it, once, like the C++ and Rust reactors.
func TestReactorHandleSendsRuntimeReadyOnce(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	peer := fds[1]

	hub, err := NewNeuronHubFromParameters(DispatchBase{}, ContainerParameters{NeuronFD: int32(fds[0])})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	reactor := NewReactor[reactorEvent]()
	handle, err := reactor.AttachNeuron(hub)
	if err != nil {
		t.Fatalf("attach neuron: %v", err)
	}

	if err := handle.RuntimeReady(context.Background()); err != nil {
		t.Fatalf("runtime ready: %v", err)
	}
	if err := handle.RuntimeReady(context.Background()); err != nil {
		t.Fatalf("second runtime ready: %v", err)
	}
	if err := handle.SignalReady(); err != nil {
		t.Fatalf("ready: %v", err)
	}

	want := append(BuildRuntimeReadyFrame(), BuildMessageFrame(ContainerTopicHealthy, mustReadyPayload(t))...)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(fdReader(peer), got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("frames = %x, want runtimeReady then healthy %x", got, want)
	}

	_ = syscall.Close(peer)
	if event, err := reactor.Wait(); err != nil || event.Neuron == nil || *event.Neuron != NeuronEventClosed {
		t.Fatalf("unexpected close event: err=%v event=%+v", err, event)
	}
	_ = hub.Close()
}

type fleetDispatch struct {
	DispatchBase
	notices chan<- FleetClusters
}

func (dispatch fleetDispatch) FleetClusters(_ *NeuronHub, notice FleetClusters) {
	dispatch.notices <- notice
}

func TestReactorHandleFleetClusters(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	peer := fds[1]
	notices := make(chan FleetClusters, 1)
	hub, err := NewNeuronHubFromParameters(fleetDispatch{notices: notices}, ContainerParameters{NeuronFD: int32(fds[0])})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	defer hub.Close()
	reactor := NewReactor[reactorEvent]()
	handle, err := reactor.AttachNeuron(hub)
	if err != nil {
		t.Fatalf("attach neuron: %v", err)
	}

	// The report before the notice sends nothing, so the first bytes are those
	// of the one after it.
	early := sendingProgress
	early.State = CousinStreamWaiting
	if err := handle.ReportCousinProgress(early); err != nil {
		t.Fatalf("report before the notice: %v", err)
	}
	if _, err := syscall.Write(peer, fixtureBytes(t, "frame.fleet_clusters.three.bin")); err != nil {
		t.Fatalf("write: %v", err)
	}
	notice := <-notices
	if latest, known := handle.FleetClusters(); !known || !reflect.DeepEqual(latest, notice) || latest.LocalTag != 23 {
		t.Fatalf("latest = %#v, notice = %#v", latest, notice)
	}
	if err := handle.ReportCousinProgress(sendingProgress); err != nil {
		t.Fatalf("report: %v", err)
	}
	expected := fixtureBytes(t, "frame.cousin_progress.sending.bin")
	got := make([]byte, len(expected))
	if _, err := io.ReadFull(fdReader(peer), got); err != nil || string(got) != string(expected) {
		t.Fatalf("read %x, %v, want %x", got, err, expected)
	}

	_ = syscall.Close(peer)
	if event, err := reactor.Wait(); err != nil || event.Neuron == nil || *event.Neuron != NeuronEventClosed {
		t.Fatalf("unexpected close event: err=%v event=%+v", err, event)
	}
}

type handoverDispatch struct {
	DispatchBase
	notices chan<- PairingHandover
}

func (dispatch handoverDispatch) PairingHandover(_ *NeuronHub, retiring U128, replacement U128, deadlineMs uint32) {
	dispatch.notices <- PairingHandover{Retiring: retiring, Replacement: replacement, DeadlineMs: deadlineMs}
}

func TestReactorHandlePairingHandover(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	peer := fds[1]
	notices := make(chan PairingHandover, 1)
	hub, err := NewNeuronHubFromParameters(handoverDispatch{notices: notices}, ContainerParameters{NeuronFD: int32(fds[0])})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	defer hub.Close()
	reactor := NewReactor[reactorEvent]()
	handle, err := reactor.AttachNeuron(hub)
	if err != nil {
		t.Fatalf("attach neuron: %v", err)
	}
	exchange := func(expected []byte, reply []byte) {
		t.Helper()
		got := make([]byte, len(expected))
		if _, err := io.ReadFull(fdReader(peer), got); err != nil || string(got) != string(expected) {
			t.Fatalf("read %x, %v, want %x", got, err, expected)
		}
		if _, err := syscall.Write(peer, reply); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	if err := handle.DeclarePairingHandover(); err != nil {
		t.Fatalf("declare: %v", err)
	}
	exchange(BuildMessageFrame(ContainerTopicPing, nil), fixtureBytes(t, "frame.pong.capabilities_handover.bin"))
	exchange(fixtureBytes(t, "frame.pairing_handover.declare.bin"), fixtureBytes(t, "frame.pairing_handover.notice.bin"))
	handover := <-notices
	if err := handle.ConfirmPairingHandover(handover.Retiring); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	exchange(fixtureBytes(t, "frame.pairing_handover.confirm.bin"), nil)

	_ = syscall.Close(peer)
	if event, err := reactor.Wait(); err != nil || event.Neuron == nil || *event.Neuron != NeuronEventClosed {
		t.Fatalf("unexpected close event: err=%v event=%+v", err, event)
	}
}

func mustReadyPayload(t *testing.T) []byte {
	t.Helper()
	payload, err := EncodeResizeAdoptionDeclaration(ResizeAdoptionDeclaration{AdoptionTimeoutSeconds: ResizeAdoptionDefaultTimeoutSeconds})
	if err != nil {
		t.Fatalf("declaration: %v", err)
	}
	return payload
}

type fdReader int

func (fd fdReader) Read(buffer []byte) (int, error) {
	count, err := syscall.Read(int(fd), buffer)
	if count < 0 {
		count = 0
	}
	if err == nil && count == 0 && len(buffer) > 0 {
		return 0, io.EOF
	}
	return count, err
}

func attachedReactor(t *testing.T) (*Reactor[reactorEvent], *NeuronHub, int) {
	t.Helper()
	t.Setenv("PRODIGY_NEURON_LISTENER_FD", "")
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	hub, err := NewNeuronHubFromParameters(DispatchBase{}, ContainerParameters{NeuronFD: int32(fds[0])})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	reactor := NewReactor[reactorEvent]()
	if _, err := reactor.AttachNeuron(hub); err != nil {
		t.Fatalf("attach: %v", err)
	}
	return reactor, hub, fds[1]
}

// Shutdown is the reactor's last Neuron event: the end of the stream after
// stop is not reported as Closed.
func TestReactorShutdownIsTheLastNeuronEvent(t *testing.T) {
	reactor, _, peer := attachedReactor(t)
	if _, err := syscall.Write(peer, BuildMessageFrame(ContainerTopicStop, nil)); err != nil {
		t.Fatalf("write stop: %v", err)
	}
	if event, err := reactor.Wait(); err != nil || event.Neuron == nil || *event.Neuron != NeuronEventShutdown {
		t.Fatalf("shutdown event: err=%v event=%+v", err, event)
	}
	_ = syscall.Close(peer)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if event, err := reactor.Next(ctx); err != context.DeadlineExceeded {
		t.Fatalf("event after shutdown: err=%v event=%+v", err, event)
	}
}

// Without a listener only a clean end of stream is Closed; a stream cut in
// the middle of a frame is an error, as before re-attach existed.
func TestReactorReportsATruncatedStreamAsAnError(t *testing.T) {
	reactor, _, peer := attachedReactor(t)
	ping := BuildMessageFrame(ContainerTopicPing, nil)
	if _, err := syscall.Write(peer, ping[:3]); err != nil {
		t.Fatalf("write half frame: %v", err)
	}
	_ = syscall.Close(peer)

	event, err := reactor.Wait()
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated stream: err=%v event=%+v, want ErrUnexpectedEOF", err, event)
	}
}

// A reactor starts no goroutine of its own until Events is used.
func TestNewReactorStartsNoGoroutine(t *testing.T) {
	before := runtime.NumGoroutine()
	reactors := make([]*Reactor[reactorEvent], 0, 200)
	for range 200 {
		reactors = append(reactors, NewReactor[reactorEvent]())
	}
	if after := runtime.NumGoroutine(); after > before+5 {
		t.Fatalf("goroutines %d -> %d after 200 reactors", before, after)
	}
	runtime.KeepAlive(reactors)
}

// Events delivers in order through its goroutine, and Close stops it.
func TestReactorEventsGoroutineStopsAtClose(t *testing.T) {
	before := runtime.NumGoroutine()
	reactor := NewReactor[reactorEvent]()
	sink := reactor.Sink()
	for value := range 5 {
		sink.Emit(reactorEvent(value))
	}
	events := reactor.Events()
	for value := range 5 {
		result := <-events
		if result.Err != nil || result.Event.App == nil || *result.Event.App != reactorEvent(value) {
			t.Fatalf("event %d = %+v", value, result)
		}
	}
	reactor.Close()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines %d after Close, %d before", runtime.NumGoroutine(), before)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := reactor.Wait(); err != io.EOF {
		t.Fatalf("wait after close = %v, want EOF", err)
	}
}

// Run returns nil once it has handled stop, while the Neuron still holds the
// stream open.
func TestRunReturnsAtStop(t *testing.T) {
	t.Setenv("PRODIGY_NEURON_LISTENER_FD", "")
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	peer := fds[1]
	defer syscall.Close(peer)
	hub, err := NewNeuronHubFromParameters(DispatchBase{}, ContainerParameters{NeuronFD: int32(fds[0])})
	if err != nil {
		t.Fatalf("new hub: %v", err)
	}
	defer hub.Close()

	done := make(chan error, 1)
	go func() { done <- hub.Run() }()
	if _, err := syscall.Write(peer, BuildMessageFrame(ContainerTopicStop, nil)); err != nil {
		t.Fatalf("write stop: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run at stop = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("run kept reading after stop")
	}
}
