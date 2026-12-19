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
type Reactor[T any] struct {
	queue  *reactorQueue[T]
	events chan ReactorResult[T]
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
	select {
	case queue.wake <- struct{}{}:
	default:
	}
}

// pump moves queued results, in order, to the consumer channel.
func (queue *reactorQueue[T]) pump(events chan<- ReactorResult[T]) {
	for {
		queue.mutex.Lock()
		if len(queue.pending) == 0 {
			queue.mutex.Unlock()
			<-queue.wake
			continue
		}
		result := queue.pending[0]
		queue.pending[0] = ReactorResult[T]{}
		queue.pending = queue.pending[1:]
		queue.mutex.Unlock()
		events <- result
	}
}

type NeuronHandle struct {
	parameters       ContainerParameters
	hub              *NeuronHub
	readySent        bool
	runtimeReadySent bool
}

func NewReactor[T any]() *Reactor[T] {
	reactor := &Reactor[T]{
		queue:  &reactorQueue[T]{wake: make(chan struct{}, 1)},
		events: make(chan ReactorResult[T]),
	}
	go reactor.queue.pump(reactor.events)
	return reactor
}

func (reactor *Reactor[T]) Next(ctx context.Context) (ReactorEvent[T], error) {
	select {
	case <-ctx.Done():
		return ReactorEvent[T]{}, ctx.Err()
	case result, ok := <-reactor.events:
		if !ok {
			return ReactorEvent[T]{}, io.EOF
		}
		if result.Err != nil {
			return ReactorEvent[T]{}, result.Err
		}
		return result.Event, nil
	}
}

func (reactor *Reactor[T]) Wait() (ReactorEvent[T], error) {
	return reactor.Next(context.Background())
}

func (reactor *Reactor[T]) Events() <-chan ReactorResult[T] {
	return reactor.events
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

	// The reader runs until the stream ends. A stop frame is reported once as
	// NeuronEventShutdown and reading continues to the end of the stream. A
	// connection lost before stop is re-attached on the listener from
	// PRODIGY_NEURON_LISTENER_FD (see NeuronHub.Reattach); without one, or
	// after stop, the end of the stream is NeuronEventClosed.
	go func() {
		shutdownReported := false
		for {
			err := hub.RunOnce()
			for err != nil && hub.canReattachAfter(err) {
				err = hub.Reattach()
			}
			if err != nil {
				if isNeuronConnectionLoss(err) {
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

			if hub.ShutdownRequested() && !shutdownReported {
				shutdownReported = true
				shutdown := NeuronEventShutdown
				reactor.queue.push(ReactorResult[T]{
					Event: ReactorEvent[T]{
						Neuron: &shutdown,
					},
				})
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
