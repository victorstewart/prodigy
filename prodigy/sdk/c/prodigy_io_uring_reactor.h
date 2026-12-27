/* Copyright 2026 Victor Stewart */
/* SPDX-License-Identifier: Apache-2.0 */

#ifndef PRODIGY_IO_URING_REACTOR_H
#define PRODIGY_IO_URING_REACTOR_H

#include "prodigy_neuron_hub.h"

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum prodigy_io_uring_neuron_event {
  PRODIGY_IO_URING_NEURON_EVENT_SHUTDOWN = 1,
  PRODIGY_IO_URING_NEURON_EVENT_CLOSED = 2
} prodigy_io_uring_neuron_event;

typedef enum prodigy_io_uring_reactor_event_kind {
  PRODIGY_IO_URING_REACTOR_EVENT_APP = 1,
  PRODIGY_IO_URING_REACTOR_EVENT_NEURON = 2
} prodigy_io_uring_reactor_event_kind;

typedef struct prodigy_io_uring_reactor_event {
  prodigy_io_uring_reactor_event_kind kind;
  uint64_t app_event;
  prodigy_io_uring_neuron_event neuron_event;
} prodigy_io_uring_reactor_event;

/* The reactor owns the Neuron stream of each attached hub. Frames go out
 * whole and in order, one send in flight per stream. The hub's own calls
 * (prodigy_neuron_hub_publish_statistic, _adopt_resource_delta, ...) stay
 * usable on the reactor's thread: they write at once when nothing is queued,
 * and otherwise wait behind the queued frames. When the stream ends
 * before `stop` and the hub has a listener (PRODIGY_NEURON_LISTENER_FD), the
 * reactor accepts the restarted Neuron's connection, replays the latched
 * ready and runtimeReady frames on it and keeps going without an event;
 * without a listener a clean end of the stream is reported as
 * PRODIGY_IO_URING_NEURON_EVENT_CLOSED, and a reset, broken pipe or
 * not-connected error on a read or send as PRODIGY_RESULT_IO. `stop` is reported as
 * PRODIGY_IO_URING_NEURON_EVENT_SHUTDOWN, the stream's last event: frames
 * behind it are not read and its end is not reported, while frames queued
 * before it are still sent by later calls to prodigy_io_uring_reactor_next. */
typedef struct prodigy_io_uring_reactor prodigy_io_uring_reactor;

/* The most encoded frame bytes a reactor holds for the next Neuron while no
 * stream is open, not counting the replay; the same in every SDK. A frame
 * that would pass it is refused whole with PRODIGY_RESULT_IO and errno
 * ENOBUFS. */
#define PRODIGY_HELD_FRAME_BYTES_MAX (16u * 1024u * 1024u)

typedef struct prodigy_io_uring_neuron_handle {
  prodigy_io_uring_reactor *reactor;
  size_t index;
  uint8_t ready_sent;
} prodigy_io_uring_neuron_handle;

prodigy_io_uring_reactor *prodigy_io_uring_reactor_create(void);
void prodigy_io_uring_reactor_destroy(prodigy_io_uring_reactor *reactor);

prodigy_result prodigy_io_uring_reactor_attach_neuron(
    prodigy_io_uring_reactor *reactor,
    prodigy_neuron_hub *hub,
    uint8_t auto_ack_credentials_refresh,
    prodigy_io_uring_neuron_handle *handle);

prodigy_result prodigy_io_uring_reactor_attach_neuron_with_auto_acks(
    prodigy_io_uring_reactor *reactor,
    prodigy_neuron_hub *hub,
    prodigy_io_uring_neuron_handle *handle);

prodigy_result prodigy_io_uring_reactor_once_writable(
    prodigy_io_uring_reactor *reactor,
    int fd,
    uint64_t app_event);

prodigy_result prodigy_io_uring_reactor_once_readable(
    prodigy_io_uring_reactor *reactor,
    int fd,
    uint64_t app_event);

prodigy_result prodigy_io_uring_reactor_next(
    prodigy_io_uring_reactor *reactor,
    prodigy_io_uring_reactor_event *event);

/* Queues the ready frame (healthy with the resize declaration, then the
 * latest resize answer). Once per handle; latched in the hub. */
prodigy_result prodigy_io_uring_neuron_ready(
    prodigy_io_uring_neuron_handle *handle);

/* Queues an empty runtimeReady frame: the Brain pairs this container only
 * after it. Call when the process can handle live pairings: an advertiser
 * once it listens, a subscriber before it waits for its first pairing. Once
 * per handle; latched in the hub. */
prodigy_result prodigy_io_uring_neuron_runtime_ready(
    prodigy_io_uring_neuron_handle *handle);

/* prodigy_neuron_hub_report_credential_failing, queued on this reactor. */
prodigy_result prodigy_io_uring_neuron_report_credential_failing(
    prodigy_io_uring_neuron_handle *handle,
    prodigy_credential_kind kind,
    const uint8_t *name,
    size_t name_length,
    uint64_t generation,
    const uint8_t *reason,
    size_t reason_length);

/* prodigy_neuron_hub_declare_pairing_handover and
 * prodigy_neuron_hub_confirm_pairing_handover, queued on this reactor. While it
 * waits for a restarted Neuron, a declaration goes out with the replay and a
 * confirmation is not sent: it was for the connection that is gone. */
prodigy_result prodigy_io_uring_neuron_declare_pairing_handover(
    prodigy_io_uring_neuron_handle *handle);
prodigy_result prodigy_io_uring_neuron_confirm_pairing_handover(
    prodigy_io_uring_neuron_handle *handle,
    const prodigy_u128 *retiring);

/* prodigy_neuron_hub_report_cousin_progress, queued on this reactor. Not sent
 * while it waits for a restarted Neuron: that connection has carried no fleet
 * notice. */
prodigy_result prodigy_io_uring_neuron_report_cousin_progress(
    prodigy_io_uring_neuron_handle *handle,
    const prodigy_cousin_progress *progress);

prodigy_result prodigy_io_uring_parse_ipv6_socket_address(
    const char *address_text,
    uint16_t port,
    struct sockaddr_in6 *address);

#ifdef __cplusplus
}
#endif

#endif
