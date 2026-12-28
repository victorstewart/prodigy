// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"net"
	"testing"
	"time"

	neuronhub "github.com/victorstewart/prodigy/prodigy/sdk/go/v2"
)

func TestSubscriber(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		name := "timeout"
		if revoke {
			name = "revoke"
		}
		t.Run(name, func(t *testing.T) {
			listen := func() (*net.TCPListener, neuronhub.SubscriptionPairing) {
				l, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { l.Close() })
				l.SetDeadline(time.Now().Add(4 * time.Second))
				addr := l.Addr().(*net.TCPAddr).AddrPort()
				return l, neuronhub.SubscriptionPairing{
					Activate:            true,
					Role:                neuronhub.ServiceRoleClients,
					PeerApplicationName: advertiserApplication,
					Address:             addr.Addr().As16(),
					Port:                addr.Port(),
				}
			}
			silent, first := listen()
			healthy, second := listen()
			second.Secret[0] = 1
			reactor := neuronhub.NewReactor[meshEvent]()
			defer reactor.Close()
			send := func(p neuronhub.SubscriptionPairing) {
				reactor.Sink().Emit(meshEvent{Kind: eventSubscriptionPairing, Subscription: p})
			}
			send(first)
			done := make(chan bool, 1)
			go func() {
				ok, err := runSubscriberPing(reactor)
				done <- ok && err == nil
			}()

			conn, err := silent.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			var ping [4]byte
			if _, err := io.ReadFull(conn, ping[:]); err != nil || string(ping[:]) != meshPingPayload {
				t.Fatalf("first ping %q: %v", ping, err)
			}
			send(second)
			if revoke {
				first.Activate = false
				send(first)
				conn.SetReadDeadline(time.Now().Add(time.Second))
			}
			if _, err := conn.Read(ping[:]); err != io.EOF {
				t.Fatalf("first connection still open: %v", err)
			}
			peer, err := healthy.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			if err := handlePing(peer); err != nil {
				t.Fatal(err)
			}
			select {
			case ok := <-done:
				if !ok {
					t.Fatal("subscriber failed")
				}
			case <-time.After(time.Second):
				t.Fatal("subscriber did not finish")
			}
		})
	}
}
