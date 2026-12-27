// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"time"

	neuronhub "github.com/victorstewart/prodigy/prodigy/sdk/go/v2"
)

// The advertiser's application name, as its deployment plan declares it. The
// subscriber recognizes its pairing by this name and the clients role.
const advertiserApplication = "GoMeshPingPongAdvertiser"

const (
	meshPingPayload          = "ping"
	meshPongPayload          = "pong"
	meshTimeout              = 5 * time.Second
	statDatacenterTag        = uint64(0x6d6573680001)
	statStartupPairings      = uint64(0x6d6573680002)
	statAdvertisementPairing = uint64(0x6d6573680010)
	statSubscriptionPairing  = uint64(0x6d6573680011)
	statResourceLogicalCores = uint64(0x6d6573680020)
	statResourceMemoryMB     = uint64(0x6d6573680021)
	statResourceStorageMB    = uint64(0x6d6573680022)
	statResourceDownscale    = uint64(0x6d6573680023)
	statResourceGraceSeconds = uint64(0x6d6573680024)
	statCredentialGeneration = uint64(0x6d6573680030)
	statCredentialTLSUpdates = uint64(0x6d6573680031)
	statCredentialAPIUpdates = uint64(0x6d6573680032)
	statCredentialRemovals   = uint64(0x6d6573680033)
)

type role uint8

const (
	roleAdvertiser role = iota + 1
	roleSubscriber
)

type eventKind uint8

const (
	eventAdvertisementPairing eventKind = iota + 1
	eventSubscriptionPairing
	eventAttemptDone
)

type meshEvent struct {
	Kind          eventKind
	Attempt       context.Context
	Success       bool
	Advertisement neuronhub.AdvertisementPairing
	Subscription  neuronhub.SubscriptionPairing
}

type meshDispatch struct {
	neuronhub.DispatchBase
	sink          neuronhub.ReactorSink[meshEvent]
	tlsIdentities map[string]neuronhub.TlsIdentity
}

func (dispatch *meshDispatch) EndOfDynamicArgs(hub *neuronhub.NeuronHub) {
	params := hub.Parameters
	dispatch.publishStats(hub,
		metric(statDatacenterTag, uint64(params.DatacenterUniqueTag)),
		metric(statStartupPairings, uint64(len(params.AdvertisementPairings)+len(params.SubscriptionPairings))),
	)
}

func (dispatch *meshDispatch) AdvertisementPairing(hub *neuronhub.NeuronHub, pairing neuronhub.AdvertisementPairing) {
	dispatch.publishStats(
		hub,
		metric(statDatacenterTag, uint64(hub.Parameters.DatacenterUniqueTag)),
		metric(statAdvertisementPairing, boolValue(pairing.Activate)),
	)
	dispatch.sink.Emit(meshEvent{
		Kind:          eventAdvertisementPairing,
		Advertisement: pairing,
	})
}

func (dispatch *meshDispatch) SubscriptionPairing(hub *neuronhub.NeuronHub, pairing neuronhub.SubscriptionPairing) {
	dispatch.publishStats(
		hub,
		metric(statDatacenterTag, uint64(hub.Parameters.DatacenterUniqueTag)),
		metric(statSubscriptionPairing, boolValue(pairing.Activate)),
	)
	dispatch.sink.Emit(meshEvent{
		Kind:         eventSubscriptionPairing,
		Subscription: pairing,
	})
}

// This example declares no resize adoption: the Neuron's own step has already
// applied the grant.
func (dispatch *meshDispatch) ResourceDelta(hub *neuronhub.NeuronHub, delta neuronhub.ResourceDelta) {
	dispatch.publishStats(
		hub,
		metric(statDatacenterTag, uint64(hub.Parameters.DatacenterUniqueTag)),
		metric(statResourceLogicalCores, uint64(delta.LogicalCores)),
		metric(statResourceMemoryMB, uint64(delta.MemoryMB)),
		metric(statResourceStorageMB, uint64(delta.StorageMB)),
		metric(statResourceDownscale, boolValue(delta.IsDownscale)),
		metric(statResourceGraceSeconds, uint64(delta.GraceSeconds)),
	)
}

func (dispatch *meshDispatch) CredentialsRefresh(hub *neuronhub.NeuronHub, delta neuronhub.CredentialDelta) {
	for _, name := range delta.RemovedTLSNames {
		delete(dispatch.tlsIdentities, name)
	}
	for _, identity := range delta.UpdatedTLS {
		dispatch.tlsIdentities[identity.Name] = identity
	}
	if err := hub.AcknowledgeCredentialsRefresh(); err != nil {
		dispatch.sink.EmitError(err)
		return
	}

	dispatch.publishStats(
		hub,
		metric(statDatacenterTag, uint64(hub.Parameters.DatacenterUniqueTag)),
		metric(statCredentialGeneration, delta.BundleGeneration),
		metric(statCredentialTLSUpdates, uint64(len(delta.UpdatedTLS))),
		metric(statCredentialAPIUpdates, uint64(len(delta.UpdatedAPI))),
		metric(statCredentialRemovals, uint64(len(delta.RemovedTLSNames)+len(delta.RemovedAPINames))),
	)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	reactor := neuronhub.NewReactor[meshEvent]()
	dispatch := &meshDispatch{sink: reactor.Sink(), tlsIdentities: map[string]neuronhub.TlsIdentity{}}
	hub, err := neuronhub.NewNeuronHub(dispatch, nil)
	if err != nil {
		return err
	}
	if hub.Parameters.CredentialBundle != nil {
		for _, identity := range hub.Parameters.CredentialBundle.TLSIdentities {
			dispatch.tlsIdentities[identity.Name] = identity
		}
	}

	// Queue the snapshot before the reader can deliver live updates.
	seedSubscriptions(dispatch.sink, hub.Parameters.SubscriptionPairings)
	handle, err := reactor.AttachNeuron(hub)
	if err != nil {
		return err
	}

	params := handle.Parameters()
	role, listenPort := detectRole(params)
	if role == roleAdvertiser {
		listener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6zero, Port: int(listenPort)})
		if err != nil {
			return err
		}
		defer listener.Close()
		servePingPong(listener, dispatch.sink)
		// The Brain pairs this container only after runtimeReady; the
		// listener is bound, so subscribers can be sent here.
		if err := handle.SignalRuntimeReady(); err != nil {
			return err
		}
		seedAdvertisements(dispatch.sink, params.AdvertisementPairings)
	} else {
		// A subscriber signals runtimeReady before it waits for a pairing.
		if err := handle.SignalRuntimeReady(); err != nil {
			return err
		}
		ready, err := runSubscriberPing(reactor)
		if err != nil || !ready {
			return err
		}
		if err := handle.SignalReady(); err != nil {
			return err
		}
	}

	for {
		event, err := reactor.Wait()
		if err != nil {
			return err
		}
		// A restarted Neuron is re-attached inside the reactor, so a Neuron
		// event here means stop (NeuronEventShutdown) or the end of the
		// stream after it.
		if event.Neuron != nil {
			return nil
		}
		if event.App == nil {
			continue
		}

		if event.App.Kind == eventAdvertisementPairing && event.App.Advertisement.Activate {
			if err := handle.SignalReady(); err != nil {
				return err
			}
		}
	}
}

func detectRole(params neuronhub.ContainerParameters) (role, uint16) {
	for _, service := range params.OwnServices {
		if service.Role == neuronhub.ServiceRoleClients {
			return roleAdvertiser, service.Port
		}
	}

	return roleSubscriber, 0
}

func seedAdvertisements(sink neuronhub.ReactorSink[meshEvent], pairings []neuronhub.AdvertisementPairing) {
	for _, pairing := range pairings {
		sink.Emit(meshEvent{
			Kind:          eventAdvertisementPairing,
			Advertisement: pairing,
		})
	}
}

func seedSubscriptions(sink neuronhub.ReactorSink[meshEvent], pairings []neuronhub.SubscriptionPairing) {
	for _, pairing := range pairings {
		sink.Emit(meshEvent{
			Kind:         eventSubscriptionPairing,
			Subscription: pairing,
		})
	}
}

func servePingPong(listener *net.TCPListener, sink neuronhub.ReactorSink[meshEvent]) {
	go func() {
		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}

				sink.EmitError(err)
				return
			}

			go func(conn *net.TCPConn) {
				// One broken subscriber does not end the advertiser.
				if err := handlePing(conn); err != nil {
					fmt.Fprintln(os.Stderr, "mesh subscriber failed:", err)
				}
			}(conn)
		}
	}()
}

func handlePing(conn *net.TCPConn) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(meshTimeout))

	request := make([]byte, len(meshPingPayload))
	if _, err := io.ReadFull(conn, request); err != nil {
		return err
	}
	if string(request) != meshPingPayload {
		return fmt.Errorf("unexpected pingpong request %q", request)
	}

	_, err := conn.Write([]byte(meshPongPayload))
	return err
}

func runSubscriberPing(reactor *neuronhub.Reactor[meshEvent]) (bool, error) {
	ctx, stop := context.WithTimeout(context.Background(), 45*time.Second)
	defer stop()

	var active []neuronhub.SubscriptionPairing
	tried := make(map[neuronhub.U128]bool)
	var attempt context.Context
	var cancel context.CancelFunc
	var current neuronhub.U128
	var retryAt time.Time
	for ctx.Err() == nil {
		wait := ctx
		endWait := func() {}
		if attempt == nil && len(active) > 0 {
			next := slices.IndexFunc(active, func(p neuronhub.Pairing) bool { return !tried[p.Secret] })
			if next < 0 {
				if retryAt.IsZero() {
					retryAt = time.Now().Add(250 * time.Millisecond)
				}
				if !time.Now().Before(retryAt) {
					clear(tried)
					continue
				}
				wait, endWait = context.WithDeadline(ctx, retryAt)
			} else {
				retryAt = time.Time{}
				p := active[next]
				current = p.Secret
				tried[current] = true
				attempt, cancel = context.WithTimeout(ctx, 2*time.Second)
				go func(dial context.Context, finish context.CancelFunc) {
					defer finish()
					err := runSubscriberPingOnce(dial, p)
					reactor.Sink().Emit(meshEvent{Kind: eventAttemptDone, Attempt: dial, Success: err == nil})
				}(attempt, cancel)
			}
		}

		event, err := reactor.Next(wait)
		endWait()
		if err == context.DeadlineExceeded && wait != ctx {
			clear(tried)
			continue
		}
		if err != nil || event.Neuron != nil {
			return false, err
		}
		if event.App == nil {
			continue
		}
		switch event.App.Kind {
		case eventAttemptDone:
			if event.App.Attempt != attempt {
				continue // Completion of a revoked attempt.
			}
			cancel()
			attempt = nil
			if event.App.Success {
				return true, nil
			}
		case eventSubscriptionPairing:
			p := event.App.Subscription
			if p.Role != neuronhub.ServiceRoleClients || p.PeerApplicationName != advertiserApplication {
				continue
			}
			i := slices.IndexFunc(active, func(old neuronhub.Pairing) bool { return old.Secret == p.Secret })
			if i >= 0 {
				if active[i] == p || (!p.Activate && active[i].Address != p.Address) {
					continue // Replay or stale revoke.
				}
				active = slices.Delete(active, i, i+1)
				delete(tried, p.Secret)
				if attempt != nil && current == p.Secret {
					cancel()
					attempt = nil
				}
			}
			if p.Activate {
				active = append(active, p)
			}
		}
	}
	return false, ctx.Err()
}

func runSubscriberPingOnce(ctx context.Context, pairing neuronhub.SubscriptionPairing) error {
	target, err := pairing.Target()
	if err != nil {
		return err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp6", target.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	if _, err := conn.Write([]byte(meshPingPayload)); err != nil {
		return err
	}

	reply := make([]byte, len(meshPongPayload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if string(reply) != meshPongPayload {
		return fmt.Errorf("unexpected pingpong reply %q", reply)
	}

	return ctx.Err()
}

func (dispatch *meshDispatch) publishStats(hub *neuronhub.NeuronHub, metrics ...neuronhub.MetricPair) {
	if err := hub.PublishStatistics(metrics); err != nil {
		dispatch.sink.EmitError(err)
	}
}

func metric(key uint64, value uint64) neuronhub.MetricPair {
	return neuronhub.MetricPair{Key: key, Value: value}
}

func boolValue(value bool) uint64 {
	if value {
		return 1
	}

	return 0
}
