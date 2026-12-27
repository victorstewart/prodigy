// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

package neuronhub

import (
	"context"
	"fmt"
	"io"
	"sync"
)

type NeuronEvent uint8

const (
	NeuronEventShutdown NeuronEvent = iota + 1
	NeuronEventClosed
)

type ReactorEvent[T any] struct {
	App    *T
	Neuron *NeuronEvent
}

type ReactorResult[T any] struct {
	Event ReactorEvent[T]
	Err   error
}

// Reactor multiplexes application and Neuron events. Its queue is unbounded:
// Emit, EmitError and the Neuron reader never block on the consumer. A bounded
// channel deadlocked once it filled, because the Neuron replays every startup
// pairing as a live frame right after connect while the consumer may itself be
// emitting (seeding startup pairings) before it starts to read.
//
// Next and Wait take results from the queue directly. Events starts one
// goroutine that moves results to a channel; Close stops it.
type Reactor[T any] struct {
	queue     *reactorQueue[T]
	eventsSet sync.Once
	events    chan ReactorResult[T]
	closeSet  sync.Once
	done      chan struct{}
}

type ReactorSink[T any] struct {
	queue *reactorQueue[T]
}

type reactorQueue[T any] struct {
	mutex   sync.Mutex
	pending []ReactorResult[T]
	wake    chan struct{}
}

func (queue *reactorQueue[T]) push(result ReactorResult[T]) {
	queue.mutex.Lock()
	queue.pending = append(queue.pending, result)
	queue.mutex.Unlock()
	queue.signal()
}

func (queue *reactorQueue[T]) signal() {
	select {
	case queue.wake <- struct{}{}:
	default:
	}
}

// pop removes the oldest result. A waiter woken for a result another waiter
// took re-checks here; one left behind by the wake token is woken again.
func (queue *reactorQueue[T]) pop() (ReactorResult[T], bool) {
	queue.mutex.Lock()
	defer queue.mutex.Unlock()
	if len(queue.pending) == 0 {
		return ReactorResult[T]{}, false
	}
	result := queue.pending[0]
	queue.pending[0] = ReactorResult[T]{}
	queue.pending = queue.pending[1:]
	if len(queue.pending) > 0 {
		queue.signal()
	}
	return result, true
}

// pump moves queued results, in order, to the consumer channel until done.
func (queue *reactorQueue[T]) pump(events chan<- ReactorResult[T], done <-chan struct{}) {
	for {
		result, ok := queue.pop()
		if !ok {
			select {
			case <-queue.wake:
				continue
			case <-done:
				return
			}
		}
		select {
		case events <- result:
		case <-done:
			return
		}
	}
}

type NeuronHandle struct {
	parameters       ContainerParameters
	hub              *NeuronHub
	readySent        bool
	runtimeReadySent bool
}

func NewReactor[T any]() *Reactor[T] {
	return &Reactor[T]{
		queue: &reactorQueue[T]{wake: make(chan struct{}, 1)},
		done:  make(chan struct{}),
	}
}

// Next returns the next result in order. After Close it returns io.EOF once
// the queue is empty.
func (reactor *Reactor[T]) Next(ctx context.Context) (ReactorEvent[T], error) {
	for {
		if result, ok := reactor.queue.pop(); ok {
			return result.Event, result.Err
		}
		select {
		case <-ctx.Done():
			return ReactorEvent[T]{}, ctx.Err()
		case <-reactor.queue.wake:
		case <-reactor.done:
			if result, ok := reactor.queue.pop(); ok {
				return result.Event, result.Err
			}
			return ReactorEvent[T]{}, io.EOF
		}
	}
}

func (reactor *Reactor[T]) Wait() (ReactorEvent[T], error) {
	return reactor.Next(context.Background())
}

// Events returns a channel of the results, fed by a goroutine started on the
// first call and stopped by Close. Use either Events or Next, not both.
func (reactor *Reactor[T]) Events() <-chan ReactorResult[T] {
	reactor.eventsSet.Do(func() {
		reactor.events = make(chan ReactorResult[T])
		go reactor.queue.pump(reactor.events, reactor.done)
	})
	return reactor.events
}

// Close stops the goroutine Events started and ends Next once the queue is
// empty. It does not close an attached hub.
func (reactor *Reactor[T]) Close() {
	reactor.closeSet.Do(func() { close(reactor.done) })
}

func (reactor *Reactor[T]) Sink() ReactorSink[T] {
	return ReactorSink[T]{
		queue: reactor.queue,
	}
}

func (reactor *Reactor[T]) Once(event T, fn func() error) {
	go func() {
		sink := reactor.Sink()
		if err := fn(); err != nil {
			sink.EmitError(err)
			return
		}

		sink.Emit(event)
	}()
}

func (reactor *Reactor[T]) AttachNeuron(hub *NeuronHub) (*NeuronHandle, error) {
	if hub == nil {
		return nil, fmt.Errorf("prodigy: hub is nil")
	}

	handle := &NeuronHandle{
		parameters: hub.Parameters,
		hub:        hub,
	}

	// The reader reports a stop frame as NeuronEventShutdown, its last
	// Neuron event, and stops reading. A connection lost before stop is
	// re-attached on the listener from PRODIGY_NEURON_LISTENER_FD (see
	// NeuronHub.Reattach). Otherwise a clean end of the stream is
	// NeuronEventClosed and any other read error is reported as an error.
	go func() {
		for {
			err := hub.RunOnce()
			for err != nil && hub.canReattachAfter(err) {
				err = hub.Reattach()
			}
			if err != nil {
				if err == io.EOF {
					closed := NeuronEventClosed
					reactor.queue.push(ReactorResult[T]{
						Event: ReactorEvent[T]{
							Neuron: &closed,
						},
					})
				} else {
					reactor.queue.push(ReactorResult[T]{Err: err})
				}
				return
			}

			if hub.ShutdownRequested() {
				shutdown := NeuronEventShutdown
				reactor.queue.push(ReactorResult[T]{
					Event: ReactorEvent[T]{
						Neuron: &shutdown,
					},
				})
				return
			}
		}
	}()

	return handle, nil
}

func (handle *NeuronHandle) Parameters() ContainerParameters {
	return handle.parameters
}

func (handle *NeuronHandle) Ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return handle.SignalReady()
}

func (handle *NeuronHandle) SignalReady() error {
	if handle.readySent {
		return nil
	}

	if err := handle.hub.SignalReady(); err != nil {
		return err
	}

	handle.readySent = true
	return nil
}

// RuntimeReady sends the empty runtimeReady frame once: the Brain pairs this
// container only after it, so an advertiser calls it after binding its
// listener and a subscriber before waiting for its first pairing.
func (handle *NeuronHandle) RuntimeReady(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return handle.SignalRuntimeReady()
}

func (handle *NeuronHandle) SignalRuntimeReady() error {
	if handle.runtimeReadySent {
		return nil
	}

	if err := handle.hub.SignalRuntimeReady(); err != nil {
		return err
	}

	handle.runtimeReadySent = true
	return nil
}

// ReportCredentialFailing is NeuronHub.ReportCredentialFailing.
func (handle *NeuronHandle) ReportCredentialFailing(kind CredentialKind, name string, generation uint64, reason string) error {
	return handle.hub.ReportCredentialFailing(kind, name, generation, reason)
}

// DeclarePairingHandover is NeuronHub.DeclarePairingHandover. The notices reach
// the hub's Dispatch, like every other frame.
func (handle *NeuronHandle) DeclarePairingHandover() error {
	return handle.hub.DeclarePairingHandover()
}

// ConfirmPairingHandover is NeuronHub.ConfirmPairingHandover.
func (handle *NeuronHandle) ConfirmPairingHandover(retiring U128) error {
	return handle.hub.ConfirmPairingHandover(retiring)
}

// FleetClusters is NeuronHub.FleetClusters.
func (handle *NeuronHandle) FleetClusters() (FleetClusters, bool) {
	return handle.hub.FleetClusters()
}

// ReportCousinProgress is NeuronHub.ReportCousinProgress.
func (handle *NeuronHandle) ReportCousinProgress(progress CousinProgress) error {
	return handle.hub.ReportCousinProgress(progress)
}

func (sink ReactorSink[T]) Emit(event T) {
	eventCopy := event
	sink.queue.push(ReactorResult[T]{
		Event: ReactorEvent[T]{
			App: &eventCopy,
		},
	})
}

func (sink ReactorSink[T]) EmitError(err error) {
	sink.queue.push(ReactorResult[T]{Err: err})
}
