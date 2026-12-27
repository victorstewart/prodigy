/* Copyright 2026 Victor Stewart */
/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "prodigy_io_uring_reactor.h"

#include <errno.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <liburing.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum prodigy_io_uring_operation {
  PRODIGY_IO_URING_OPERATION_NEURON_RECV = 1,
  PRODIGY_IO_URING_OPERATION_NEURON_SEND = 2,
  PRODIGY_IO_URING_OPERATION_WATCH_POLL = 3,
  PRODIGY_IO_URING_OPERATION_NEURON_ACCEPT = 4,
  /* A poll linked ahead of a recv or send that found the socket not ready;
   * its own completion carries nothing. */
  PRODIGY_IO_URING_OPERATION_LINKED_POLL = 5
};

/* One queued outbound frame. Only the head of a source's queue is ever in
 * flight, so frames reach the Neuron whole and in order. */
typedef struct prodigy_io_uring_send_item {
  struct prodigy_io_uring_send_item *next;
  prodigy_bytes frame;
  size_t offset;
  uint32_t generation;
} prodigy_io_uring_send_item;

typedef struct prodigy_io_uring_neuron_source {
  /* NULL once the application has destroyed it. */
  prodigy_neuron_hub *hub;
  prodigy_io_uring_reactor *reactor;
  size_t index;
  prodigy_frame_decoder decoder;
  int fd;
  uint8_t auto_ack_credentials_refresh;
  /* Bumped whenever the stream is replaced; completions carry it, so one
   * that belongs to a lost stream is recognised and dropped. */
  uint32_t generation;
  prodigy_io_uring_send_item *send_head;
  prodigy_io_uring_send_item *send_tail;
  uint8_t send_in_flight;
  /* In-flight sends of lost streams, freed when the kernel completes them. */
  prodigy_io_uring_send_item *orphans;
  /* Waiting on the listener for a restarted Neuron. */
  uint8_t accepting;
  /* Bytes of the frames queued while accepting, held for the next Neuron;
   * at most PRODIGY_HELD_FRAME_BYTES_MAX. */
  size_t held_bytes;
  /* The stream ended for good (after stop, or without a listener). */
  uint8_t closed;
  /* SHUTDOWN was reported: the stream is no longer read and reports nothing
   * more; what was queued before it is still sent. */
  uint8_t stopped;
  /* The decoder may still hold complete frames not yet handled. */
  uint8_t frames_pending;
  uint8_t ready_sent;
  uint8_t runtime_ready_sent;
  uint8_t read_buffer[4096];
} prodigy_io_uring_neuron_source;

typedef struct prodigy_io_uring_watch_op {
  int fd;
  uint64_t app_event;
  unsigned poll_mask;
  uint8_t in_use;
} prodigy_io_uring_watch_op;

struct prodigy_io_uring_reactor {
  struct io_uring ring;
  uint8_t initialized;
  /* Each source is its own allocation: an armed recv points into its
   * read_buffer, which must not move when another Neuron is attached. */
  prodigy_io_uring_neuron_source **neurons;
  size_t neuron_count;
  /* Watch slots are reused once their poll completes. */
  prodigy_io_uring_watch_op *watches;
  size_t watch_count;
  size_t *free_watches;
  size_t free_watch_count;
};

static uint64_t prodigy_io_uring_pack_user_data(
    enum prodigy_io_uring_operation operation,
    size_t index,
    uint32_t generation)
{
  return (((uint64_t)generation) << 32u) | ((((uint64_t)index) & 0xffffffu) << 8u) | (uint64_t)operation;
}

static enum prodigy_io_uring_operation prodigy_io_uring_unpack_operation(uint64_t user_data)
{
  return (enum prodigy_io_uring_operation)(user_data & 0xffu);
}

static size_t prodigy_io_uring_unpack_index(uint64_t user_data)
{
  return (size_t)((user_data >> 8u) & 0xffffffu);
}

static uint32_t prodigy_io_uring_unpack_generation(uint64_t user_data)
{
  return (uint32_t)(user_data >> 32u);
}

static prodigy_result prodigy_io_uring_set_nonblocking(int fd)
{
  int flags = 0;

  flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0)
  {
    return PRODIGY_RESULT_IO;
  }

  if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
  {
    return PRODIGY_RESULT_IO;
  }

  return PRODIGY_RESULT_OK;
}

/* A full submission queue is not an error: submit what is queued and take
 * the slot that frees. */
static struct io_uring_sqe *prodigy_io_uring_get_sqe(prodigy_io_uring_reactor *reactor)
{
  struct io_uring_sqe *sqe = io_uring_get_sqe(&reactor->ring);
  unsigned attempts = 0;
  while (sqe == NULL && attempts < 16u)
  {
    int submitted = io_uring_submit(&reactor->ring);
    attempts += 1u;
    if (submitted < 0 && submitted != -EINTR && submitted != -EAGAIN)
    {
      errno = -submitted;
      return NULL;
    }
    sqe = io_uring_get_sqe(&reactor->ring);
  }
  if (sqe == NULL)
  {
    errno = EBUSY;
  }
  return sqe;
}

static int prodigy_io_uring_connection_lost(int result)
{
  return result == 0 || result == -ECONNRESET || result == -EPIPE || result == -ENOTCONN;
}

static void prodigy_io_uring_free_send_list(prodigy_io_uring_send_item *item)
{
  while (item != NULL)
  {
    prodigy_io_uring_send_item *next = item->next;
    prodigy_bytes_free(&item->frame);
    free(item);
    item = next;
  }
}

prodigy_result prodigy_io_uring_parse_ipv6_socket_address(
    const char *address_text,
    uint16_t port,
    struct sockaddr_in6 *address)
{
  if (address_text == NULL || address == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(address, 0, sizeof(*address));
  address->sin6_family = AF_INET6;
  address->sin6_port = htons(port);
  return (inet_pton(AF_INET6, address_text, &address->sin6_addr) == 1)
             ? PRODIGY_RESULT_OK
             : PRODIGY_RESULT_ARGUMENT;
}

static prodigy_result prodigy_io_uring_append_neuron(
    prodigy_io_uring_reactor *reactor,
    prodigy_io_uring_neuron_source *source,
    size_t *index_out)
{
  prodigy_io_uring_neuron_source **next = NULL;

  if (reactor->neuron_count >= 0xffffffu)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }
  next = (prodigy_io_uring_neuron_source **)realloc(
      reactor->neurons,
      (reactor->neuron_count + 1u) * sizeof(*reactor->neurons));
  if (next == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  reactor->neurons = next;
  reactor->neurons[reactor->neuron_count] = source;
  *index_out = reactor->neuron_count;
  reactor->neuron_count += 1u;
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_io_uring_take_watch_slot(
    prodigy_io_uring_reactor *reactor,
    size_t *index_out)
{
  prodigy_io_uring_watch_op *next = NULL;
  size_t *next_free = NULL;

  if (reactor->free_watch_count > 0u)
  {
    reactor->free_watch_count -= 1u;
    *index_out = reactor->free_watches[reactor->free_watch_count];
    return PRODIGY_RESULT_OK;
  }
  if (reactor->watch_count >= 0xffffffu)
  {
    return PRODIGY_RESULT_MEMORY;
  }

  next = (prodigy_io_uring_watch_op *)realloc(
      reactor->watches,
      (reactor->watch_count + 1u) * sizeof(*reactor->watches));
  if (next == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }
  reactor->watches = next;
  /* Reserve the free-list room now, so releasing a slot never allocates. */
  next_free = (size_t *)realloc(reactor->free_watches, (reactor->watch_count + 1u) * sizeof(*reactor->free_watches));
  if (next_free == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }
  reactor->free_watches = next_free;
  memset(&reactor->watches[reactor->watch_count], 0, sizeof(*reactor->watches));
  *index_out = reactor->watch_count;
  reactor->watch_count += 1u;
  return PRODIGY_RESULT_OK;
}

static void prodigy_io_uring_release_watch_slot(prodigy_io_uring_reactor *reactor, size_t index)
{
  reactor->watches[index].in_use = 0u;
  reactor->free_watches[reactor->free_watch_count] = index;
  reactor->free_watch_count += 1u;
}

/* The Neuron stream is non-blocking, so a recv or send can complete with
 * -EAGAIN: the retry waits on a linked poll instead of spinning. */
static prodigy_result prodigy_io_uring_link_poll(
    prodigy_io_uring_reactor *reactor,
    int fd,
    unsigned poll_mask)
{
  struct io_uring_sqe *sqe = prodigy_io_uring_get_sqe(reactor);
  if (sqe == NULL)
  {
    return PRODIGY_RESULT_IO;
  }
  io_uring_prep_poll_add(sqe, fd, poll_mask);
  io_uring_sqe_set_data64(sqe, prodigy_io_uring_pack_user_data(PRODIGY_IO_URING_OPERATION_LINKED_POLL, 0u, 0u));
  sqe->flags |= IOSQE_IO_LINK;
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_io_uring_arm_neuron_recv_after_poll(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index,
    uint8_t poll_first)
{
  struct io_uring_sqe *sqe = NULL;
  prodigy_io_uring_neuron_source *source = NULL;

  if (reactor == NULL || neuron_index >= reactor->neuron_count)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  /* Reserve both entries before linking, so the link never spans a submit. */
  if (poll_first && io_uring_sq_space_left(&reactor->ring) < 2u && io_uring_submit(&reactor->ring) < 0)
  {
    return PRODIGY_RESULT_IO;
  }
  if (poll_first && prodigy_io_uring_link_poll(reactor, reactor->neurons[neuron_index]->fd, POLLIN) != PRODIGY_RESULT_OK)
  {
    return PRODIGY_RESULT_IO;
  }
  sqe = prodigy_io_uring_get_sqe(reactor);
  if (sqe == NULL)
  {
    return PRODIGY_RESULT_IO;
  }

  source = reactor->neurons[neuron_index];
  io_uring_prep_recv(
      sqe,
      source->fd,
      source->read_buffer,
      (unsigned)sizeof(source->read_buffer),
      0);
  io_uring_sqe_set_data64(
      sqe,
      prodigy_io_uring_pack_user_data(PRODIGY_IO_URING_OPERATION_NEURON_RECV, neuron_index, source->generation));
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_io_uring_arm_neuron_recv(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index)
{
  return prodigy_io_uring_arm_neuron_recv_after_poll(reactor, neuron_index, 0u);
}

static prodigy_result prodigy_io_uring_arm_neuron_accept(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index)
{
  prodigy_io_uring_neuron_source *source = reactor->neurons[neuron_index];
  struct io_uring_sqe *sqe = prodigy_io_uring_get_sqe(reactor);

  if (sqe == NULL)
  {
    return PRODIGY_RESULT_IO;
  }
  io_uring_prep_accept(sqe, prodigy_neuron_hub_listener_fd(source->hub), NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
  io_uring_sqe_set_data64(
      sqe,
      prodigy_io_uring_pack_user_data(PRODIGY_IO_URING_OPERATION_NEURON_ACCEPT, neuron_index, source->generation));
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_io_uring_submit_head_send_after_poll(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index,
    uint8_t poll_first)
{
  prodigy_io_uring_neuron_source *source = reactor->neurons[neuron_index];
  prodigy_io_uring_send_item *item = source->send_head;
  struct io_uring_sqe *sqe = NULL;

  if (item == NULL || source->send_in_flight || source->accepting || source->closed)
  {
    return PRODIGY_RESULT_OK;
  }

  if (poll_first && io_uring_sq_space_left(&reactor->ring) < 2u && io_uring_submit(&reactor->ring) < 0)
  {
    return PRODIGY_RESULT_IO;
  }
  if (poll_first && prodigy_io_uring_link_poll(reactor, source->fd, POLLOUT) != PRODIGY_RESULT_OK)
  {
    return PRODIGY_RESULT_IO;
  }
  sqe = prodigy_io_uring_get_sqe(reactor);
  if (sqe == NULL)
  {
    return PRODIGY_RESULT_IO;
  }
  item->generation = source->generation;
  io_uring_prep_send(
      sqe,
      source->fd,
      item->frame.data + item->offset,
      (unsigned)(item->frame.size - item->offset),
      MSG_NOSIGNAL);
  io_uring_sqe_set_data64(
      sqe,
      prodigy_io_uring_pack_user_data(PRODIGY_IO_URING_OPERATION_NEURON_SEND, neuron_index, source->generation));
  source->send_in_flight = 1u;
  return PRODIGY_RESULT_OK;
}

static prodigy_result prodigy_io_uring_submit_head_send(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index)
{
  return prodigy_io_uring_submit_head_send_after_poll(reactor, neuron_index, 0u);
}

/* Queues `frame` (taking its bytes) behind the source's earlier frames. */
static prodigy_result prodigy_io_uring_queue_send_bytes(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index,
    prodigy_bytes *frame,
    uint8_t at_front)
{
  prodigy_io_uring_neuron_source *source = reactor->neurons[neuron_index];
  prodigy_io_uring_send_item *item = NULL;

  if (frame->size == 0u)
  {
    prodigy_bytes_free(frame);
    return PRODIGY_RESULT_OK;
  }
  if (source->closed)
  {
    prodigy_bytes_free(frame);
    errno = EPIPE;
    return PRODIGY_RESULT_IO;
  }

  if (source->accepting)
  {
    if (frame->size > (size_t)PRODIGY_HELD_FRAME_BYTES_MAX - source->held_bytes)
    {
      prodigy_bytes_free(frame);
      errno = ENOBUFS;
      return PRODIGY_RESULT_IO;
    }
  }

  item = (prodigy_io_uring_send_item *)calloc(1, sizeof(*item));
  if (item == NULL)
  {
    prodigy_bytes_free(frame);
    return PRODIGY_RESULT_MEMORY;
  }
  if (source->accepting)
  {
    source->held_bytes += frame->size;
  }
  item->frame = *frame;
  frame->data = NULL;
  frame->size = 0;

  if (at_front && source->send_in_flight == 0u)
  {
    item->next = source->send_head;
    source->send_head = item;
    if (source->send_tail == NULL)
    {
      source->send_tail = item;
    }
  }
  else
  {
    if (source->send_tail != NULL)
    {
      source->send_tail->next = item;
    }
    else
    {
      source->send_head = item;
    }
    source->send_tail = item;
  }

  return prodigy_io_uring_submit_head_send(reactor, neuron_index);
}

/* Takes the frames of the hub's own calls while bytes are queued ahead of
 * them or no stream is open. */
static prodigy_result prodigy_io_uring_queue_hub_frames(
    void *context,
    const uint8_t *frames,
    size_t size,
    uint8_t this_stream_only)
{
  prodigy_io_uring_neuron_source *source = (prodigy_io_uring_neuron_source *)context;
  prodigy_bytes copy;

  if (source->closed || (source->accepting == 0u && source->send_head == NULL))
  {
    return PRODIGY_RESULT_AGAIN;
  }
  if (size == 0u || (source->accepting && this_stream_only))
  {
    return PRODIGY_RESULT_OK;
  }
  copy.data = (uint8_t *)malloc(size);
  copy.size = size;
  if (copy.data == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }
  memcpy(copy.data, frames, size);
  return prodigy_io_uring_queue_send_bytes(source->reactor, source->index, &copy, 0u);
}

static void prodigy_io_uring_hub_destroyed(void *context)
{
  ((prodigy_io_uring_neuron_source *)context)->hub = NULL;
}

static prodigy_result prodigy_io_uring_queue_ready(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index)
{
  prodigy_io_uring_neuron_source *source = reactor->neurons[neuron_index];
  prodigy_bytes frame;
  prodigy_result result = PRODIGY_RESULT_OK;

  prodigy_neuron_hub_latch_ready(source->hub);
  if (source->accepting)
  {
    /* The replay on the next connection carries it. */
    return PRODIGY_RESULT_OK;
  }
  memset(&frame, 0, sizeof(frame));
  /* The ready frame, then the latest answer to a pending resize. */
  result = prodigy_neuron_hub_build_ready_frames(source->hub, &frame);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  return prodigy_io_uring_queue_send_bytes(reactor, neuron_index, &frame, 0u);
}

static prodigy_result prodigy_io_uring_queue_runtime_ready(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index)
{
  prodigy_io_uring_neuron_source *source = reactor->neurons[neuron_index];
  prodigy_bytes frame;
  prodigy_result result = PRODIGY_RESULT_OK;

  prodigy_neuron_hub_latch_runtime_ready(source->hub);
  if (source->accepting)
  {
    return PRODIGY_RESULT_OK;
  }
  memset(&frame, 0, sizeof(frame));
  result = prodigy_build_runtime_ready_frame(&frame);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  return prodigy_io_uring_queue_send_bytes(reactor, neuron_index, &frame, 0u);
}

static prodigy_result prodigy_io_uring_queue_credential_failures(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index)
{
  prodigy_io_uring_neuron_source *source = reactor->neurons[neuron_index];
  prodigy_bytes frames;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (source->accepting)
  {
    /* The replay on the next connection asks for them. */
    return PRODIGY_RESULT_OK;
  }
  result = prodigy_neuron_hub_take_credential_failure_frames(source->hub, &frames);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  return prodigy_io_uring_queue_send_bytes(reactor, neuron_index, &frames, 0u);
}

static prodigy_result prodigy_io_uring_queue_pairing_handover(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index)
{
  prodigy_io_uring_neuron_source *source = reactor->neurons[neuron_index];
  prodigy_bytes frames;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (source->accepting)
  {
    /* The replay on the next connection asks for it. */
    return PRODIGY_RESULT_OK;
  }
  result = prodigy_neuron_hub_take_pairing_handover_frames(source->hub, &frames);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  return prodigy_io_uring_queue_send_bytes(reactor, neuron_index, &frames, 0u);
}

static prodigy_result prodigy_io_uring_queue_credentials_refresh_ack(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index)
{
  prodigy_bytes frame;
  memset(&frame, 0, sizeof(frame));
  if (prodigy_build_credentials_refresh_ack_frame(&frame) != PRODIGY_RESULT_OK)
  {
    return PRODIGY_RESULT_MEMORY;
  }
  return prodigy_io_uring_queue_send_bytes(reactor, neuron_index, &frame, 0u);
}

/* The Neuron stream ended. After stop, or without a listener, that is the
 * end: report CLOSED. Otherwise drop what belonged to the lost stream and
 * wait on the listener for the restarted Neuron, as the native hub does. */
static prodigy_result prodigy_io_uring_neuron_lost(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index,
    prodigy_io_uring_reactor_event *event)
{
  prodigy_io_uring_neuron_source *source = reactor->neurons[neuron_index];
  prodigy_io_uring_send_item *queued = source->send_head;

  if (source->send_in_flight && queued != NULL)
  {
    /* The kernel still holds the head's bytes until its completion. */
    prodigy_io_uring_send_item *in_flight = queued;
    queued = in_flight->next;
    in_flight->next = source->orphans;
    source->orphans = in_flight;
  }
  prodigy_io_uring_free_send_list(queued);
  source->send_head = NULL;
  source->send_tail = NULL;
  source->send_in_flight = 0u;
  source->frames_pending = 0u;
  source->held_bytes = 0u;
  prodigy_frame_decoder_free(&source->decoder);
  prodigy_frame_decoder_init(&source->decoder);
  source->generation += 1u;

  if (prodigy_neuron_hub_stop_requested(source->hub) || prodigy_neuron_hub_listener_fd(source->hub) < 0)
  {
    source->closed = 1u;
    event->kind = PRODIGY_IO_URING_REACTOR_EVENT_NEURON;
    event->neuron_event = PRODIGY_IO_URING_NEURON_EVENT_CLOSED;
    return PRODIGY_RESULT_OK;
  }

  source->accepting = 1u;
  {
    prodigy_result result = prodigy_io_uring_arm_neuron_accept(reactor, neuron_index);
    return (result == PRODIGY_RESULT_OK) ? PRODIGY_RESULT_AGAIN : result;
  }
}

static prodigy_result prodigy_io_uring_neuron_accepted(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index,
    int fd)
{
  prodigy_io_uring_neuron_source *source = reactor->neurons[neuron_index];
  prodigy_bytes frames;
  prodigy_result result = prodigy_neuron_hub_adopt_neuron_fd(source->hub, fd);

  if (result != PRODIGY_RESULT_OK)
  {
    (void)close(fd);
    return result;
  }
  source->fd = fd;
  source->accepting = 0u;
  /* What was held now goes to this Neuron. */
  source->held_bytes = 0u;

  /* The ready frame (with the latest resize answer) and runtimeReady go
   * first, ahead of anything queued while disconnected. */
  memset(&frames, 0, sizeof(frames));
  result = prodigy_neuron_hub_build_reattach_frames(source->hub, &frames);
  if (result == PRODIGY_RESULT_OK)
  {
    result = prodigy_io_uring_queue_send_bytes(reactor, neuron_index, &frames, 1u);
  }
  else
  {
    prodigy_bytes_free(&frames);
  }
  if (result == PRODIGY_RESULT_OK)
  {
    result = prodigy_io_uring_submit_head_send(reactor, neuron_index);
  }
  if (result == PRODIGY_RESULT_OK)
  {
    result = prodigy_io_uring_arm_neuron_recv(reactor, neuron_index);
  }
  return result;
}

static prodigy_result prodigy_io_uring_handle_frame(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index,
    const prodigy_message_frame *frame,
    prodigy_io_uring_reactor_event *event)
{
  prodigy_io_uring_neuron_source *source = NULL;
  prodigy_message_frame automatic_response;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (reactor == NULL || frame == NULL || event == NULL || neuron_index >= reactor->neuron_count)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  source = reactor->neurons[neuron_index];
  memset(&automatic_response, 0, sizeof(automatic_response));
  automatic_response.topic = PRODIGY_CONTAINER_TOPIC_NONE;

  result = prodigy_neuron_hub_handle_message_frame(source->hub, frame, &automatic_response);
  if (result != PRODIGY_RESULT_OK)
  {
    prodigy_message_frame_free(&automatic_response);
    return result;
  }

  if (automatic_response.topic != PRODIGY_CONTAINER_TOPIC_NONE)
  {
    prodigy_bytes frame_bytes;
    memset(&frame_bytes, 0, sizeof(frame_bytes));
    result = prodigy_build_message_frame(
        automatic_response.topic,
        automatic_response.payload.data,
        automatic_response.payload.size,
        &frame_bytes);
    prodigy_message_frame_free(&automatic_response);
    if (result != PRODIGY_RESULT_OK)
    {
      return result;
    }

    result = prodigy_io_uring_queue_send_bytes(reactor, neuron_index, &frame_bytes, 0u);
    if (result != PRODIGY_RESULT_OK)
    {
      return result;
    }
  }
  else
  {
    prodigy_message_frame_free(&automatic_response);
  }

  result = prodigy_io_uring_queue_credential_failures(reactor, neuron_index);
  if (result == PRODIGY_RESULT_OK)
  {
    result = prodigy_io_uring_queue_pairing_handover(reactor, neuron_index);
  }
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  /* The callback above has applied the delta: only now acknowledge it. */
  if (frame->topic == PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH &&
      frame->payload.size > 0 &&
      source->auto_ack_credentials_refresh)
  {
    result = prodigy_io_uring_queue_credentials_refresh_ack(reactor, neuron_index);
    if (result != PRODIGY_RESULT_OK)
    {
      return result;
    }
  }

  if (frame->topic == PRODIGY_CONTAINER_TOPIC_STOP)
  {
    /* SHUTDOWN is the last Neuron event: frames behind stop are not handled
     * and the recv is not re-armed. */
    source->stopped = 1u;
    source->frames_pending = 0u;
    event->kind = PRODIGY_IO_URING_REACTOR_EVENT_NEURON;
    event->neuron_event = PRODIGY_IO_URING_NEURON_EVENT_SHUTDOWN;
    return PRODIGY_RESULT_OK;
  }

  return PRODIGY_RESULT_AGAIN;
}

/* Handles the source's decoded frames until one yields an event (OK; the
 * rest wait for the next call) or the decoder needs bytes (AGAIN; the recv is
 * re-armed). */
static prodigy_result prodigy_io_uring_drain_frames(
    prodigy_io_uring_reactor *reactor,
    size_t neuron_index,
    prodigy_io_uring_reactor_event *event)
{
  prodigy_io_uring_neuron_source *source = reactor->neurons[neuron_index];

  while (1)
  {
    prodigy_message_frame frame;
    prodigy_result result = PRODIGY_RESULT_OK;

    memset(&frame, 0, sizeof(frame));
    result = prodigy_frame_decoder_next(&source->decoder, &frame);
    if (result == PRODIGY_RESULT_AGAIN)
    {
      source->frames_pending = 0u;
      return prodigy_io_uring_arm_neuron_recv(reactor, neuron_index) == PRODIGY_RESULT_OK
                 ? PRODIGY_RESULT_AGAIN
                 : PRODIGY_RESULT_IO;
    }
    if (result != PRODIGY_RESULT_OK)
    {
      source->frames_pending = 0u;
      return result;
    }

    result = prodigy_io_uring_handle_frame(reactor, neuron_index, &frame, event);
    prodigy_message_frame_free(&frame);
    if (result != PRODIGY_RESULT_AGAIN)
    {
      return result;
    }
  }
}

prodigy_io_uring_reactor *prodigy_io_uring_reactor_create(void)
{
  prodigy_io_uring_reactor *reactor = NULL;

  reactor = (prodigy_io_uring_reactor *)calloc(1, sizeof(*reactor));
  if (reactor == NULL)
  {
    return NULL;
  }

  if (io_uring_queue_init(64, &reactor->ring, 0) != 0)
  {
    free(reactor);
    return NULL;
  }

  reactor->initialized = 1u;
  return reactor;
}

void prodigy_io_uring_reactor_destroy(prodigy_io_uring_reactor *reactor)
{
  size_t index = 0;

  if (reactor == NULL)
  {
    return;
  }

  /* Tear the ring down first: no request may still point at a buffer. */
  if (reactor->initialized)
  {
    io_uring_queue_exit(&reactor->ring);
  }

  for (index = 0; index < reactor->neuron_count; index += 1u)
  {
    prodigy_io_uring_neuron_source *source = reactor->neurons[index];
    prodigy_neuron_hub_clear_frame_queue(source->hub, source);
    prodigy_frame_decoder_free(&source->decoder);
    prodigy_io_uring_free_send_list(source->send_head);
    prodigy_io_uring_free_send_list(source->orphans);
    free(source);
  }
  free(reactor->neurons);
  free(reactor->watches);
  free(reactor->free_watches);
  free(reactor);
}

prodigy_result prodigy_io_uring_reactor_attach_neuron(
    prodigy_io_uring_reactor *reactor,
    prodigy_neuron_hub *hub,
    uint8_t auto_ack_credentials_refresh,
    prodigy_io_uring_neuron_handle *handle)
{
  prodigy_io_uring_neuron_source *source = NULL;
  size_t index = 0;
  prodigy_result result = PRODIGY_RESULT_OK;
  int fd = -1;

  if (reactor == NULL || hub == NULL || handle == NULL || reactor->initialized == 0)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  fd = prodigy_neuron_hub_fd(hub);
  if (fd < 0)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  result = prodigy_io_uring_set_nonblocking(fd);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  source = (prodigy_io_uring_neuron_source *)calloc(1, sizeof(*source));
  if (source == NULL)
  {
    return PRODIGY_RESULT_MEMORY;
  }
  source->hub = hub;
  source->fd = fd;
  source->auto_ack_credentials_refresh = auto_ack_credentials_refresh;
  prodigy_frame_decoder_init(&source->decoder);

  result = prodigy_io_uring_append_neuron(reactor, source, &index);
  if (result != PRODIGY_RESULT_OK)
  {
    prodigy_frame_decoder_free(&source->decoder);
    free(source);
    return result;
  }

  source->reactor = reactor;
  source->index = index;
  {
    const prodigy_neuron_hub_frame_queue frame_queue = {
        source,
        prodigy_io_uring_queue_hub_frames,
        prodigy_io_uring_hub_destroyed};
    prodigy_neuron_hub_set_frame_queue(hub, &frame_queue);
  }

  handle->reactor = reactor;
  handle->index = index;
  handle->ready_sent = 0;
  return prodigy_io_uring_arm_neuron_recv(reactor, index);
}

prodigy_result prodigy_io_uring_reactor_attach_neuron_with_auto_acks(
    prodigy_io_uring_reactor *reactor,
    prodigy_neuron_hub *hub,
    prodigy_io_uring_neuron_handle *handle)
{
  return prodigy_io_uring_reactor_attach_neuron(reactor, hub, 1u, handle);
}

static prodigy_result prodigy_io_uring_reactor_watch(
    prodigy_io_uring_reactor *reactor,
    int fd,
    uint64_t app_event,
    unsigned poll_mask)
{
  prodigy_io_uring_watch_op *watch = NULL;
  struct io_uring_sqe *sqe = NULL;
  size_t index = 0;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (reactor == NULL || reactor->initialized == 0 || fd < 0)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  result = prodigy_io_uring_take_watch_slot(reactor, &index);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  sqe = prodigy_io_uring_get_sqe(reactor);
  if (sqe == NULL)
  {
    prodigy_io_uring_release_watch_slot(reactor, index);
    return PRODIGY_RESULT_IO;
  }

  watch = &reactor->watches[index];
  watch->fd = fd;
  watch->app_event = app_event;
  watch->poll_mask = poll_mask;
  watch->in_use = 1u;
  io_uring_prep_poll_add(sqe, watch->fd, watch->poll_mask | POLLERR | POLLHUP);
  io_uring_sqe_set_data64(
      sqe,
      prodigy_io_uring_pack_user_data(PRODIGY_IO_URING_OPERATION_WATCH_POLL, index, 0u));
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_io_uring_reactor_once_writable(
    prodigy_io_uring_reactor *reactor,
    int fd,
    uint64_t app_event)
{
  return prodigy_io_uring_reactor_watch(reactor, fd, app_event, POLLOUT);
}

prodigy_result prodigy_io_uring_reactor_once_readable(
    prodigy_io_uring_reactor *reactor,
    int fd,
    uint64_t app_event)
{
  return prodigy_io_uring_reactor_watch(reactor, fd, app_event, POLLIN);
}

prodigy_result prodigy_io_uring_reactor_next(
    prodigy_io_uring_reactor *reactor,
    prodigy_io_uring_reactor_event *event)
{
  struct io_uring_cqe *cqe = NULL;
  enum prodigy_io_uring_operation operation;
  size_t index = 0;
  uint32_t generation = 0;
  int result = 0;
  int wait_result = 0;

  if (reactor == NULL || event == NULL || reactor->initialized == 0)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  memset(event, 0, sizeof(*event));

  /* Frames decoded by an earlier call that returned at an event. */
  for (index = 0; index < reactor->neuron_count; index += 1u)
  {
    if (reactor->neurons[index]->frames_pending)
    {
      prodigy_result drained = prodigy_io_uring_drain_frames(reactor, index, event);
      if (drained != PRODIGY_RESULT_AGAIN)
      {
        return drained;
      }
    }
  }

  while (1)
  {
    wait_result = io_uring_submit_and_wait(&reactor->ring, 1);
    if (wait_result < 0 && wait_result != -EINTR && wait_result != -EAGAIN && wait_result != -EBUSY)
    {
      errno = -wait_result;
      return PRODIGY_RESULT_IO;
    }
    wait_result = io_uring_peek_cqe(&reactor->ring, &cqe);
    if (wait_result == -EAGAIN || wait_result == -EINTR)
    {
      continue;
    }
    if (wait_result < 0 || cqe == NULL)
    {
      errno = -wait_result;
      return PRODIGY_RESULT_IO;
    }

    result = cqe->res;
    operation = prodigy_io_uring_unpack_operation(io_uring_cqe_get_data64(cqe));
    index = prodigy_io_uring_unpack_index(io_uring_cqe_get_data64(cqe));
    generation = prodigy_io_uring_unpack_generation(io_uring_cqe_get_data64(cqe));
    io_uring_cqe_seen(&reactor->ring, cqe);

    switch (operation)
    {
      case PRODIGY_IO_URING_OPERATION_NEURON_RECV:
        {
          prodigy_io_uring_neuron_source *source = NULL;
          prodigy_result feed_result = PRODIGY_RESULT_OK;

          if (index >= reactor->neuron_count)
          {
            return PRODIGY_RESULT_PROTOCOL;
          }

          source = reactor->neurons[index];
          if (generation != source->generation || source->closed || source->stopped)
          {
            break;
          }
          /* Without a listener a lost stream is final and only a clean
           * end of stream is CLOSED; a reset is an I/O error, as before
           * re-attach existed. */
          if (result < 0 && prodigy_io_uring_connection_lost(result) &&
              prodigy_neuron_hub_listener_fd(source->hub) < 0)
          {
            errno = -result;
            return PRODIGY_RESULT_IO;
          }
          if (prodigy_io_uring_connection_lost(result))
          {
            feed_result = prodigy_io_uring_neuron_lost(reactor, index, event);
            if (feed_result == PRODIGY_RESULT_AGAIN)
            {
              break;
            }
            return feed_result;
          }

          if (result < 0)
          {
            if (result == -EAGAIN || result == -EINTR || result == -ECANCELED)
            {
              feed_result = prodigy_io_uring_arm_neuron_recv_after_poll(reactor, index, 1u);
              if (feed_result != PRODIGY_RESULT_OK)
              {
                return feed_result;
              }
              break;
            }

            errno = -result;
            return PRODIGY_RESULT_IO;
          }

          feed_result = prodigy_frame_decoder_feed(
              &source->decoder,
              source->read_buffer,
              (size_t)result);
          if (feed_result != PRODIGY_RESULT_OK)
          {
            return feed_result;
          }

          source->frames_pending = 1u;
          feed_result = prodigy_io_uring_drain_frames(reactor, index, event);
          if (feed_result != PRODIGY_RESULT_AGAIN)
          {
            return feed_result;
          }
          break;
        }
      case PRODIGY_IO_URING_OPERATION_NEURON_ACCEPT:
        {
          prodigy_io_uring_neuron_source *source = NULL;
          prodigy_result accept_result = PRODIGY_RESULT_OK;

          if (index >= reactor->neuron_count)
          {
            if (result >= 0)
            {
              (void)close(result);
            }
            return PRODIGY_RESULT_PROTOCOL;
          }
          source = reactor->neurons[index];
          if (generation != source->generation || source->accepting == 0u)
          {
            if (result >= 0)
            {
              (void)close(result);
            }
            break;
          }
          if (result < 0)
          {
            if (result == -EINTR || result == -EAGAIN || result == -ECONNABORTED)
            {
              accept_result = prodigy_io_uring_arm_neuron_accept(reactor, index);
              if (accept_result != PRODIGY_RESULT_OK)
              {
                return accept_result;
              }
              break;
            }
            errno = -result;
            return PRODIGY_RESULT_IO;
          }

          accept_result = prodigy_io_uring_neuron_accepted(reactor, index, result);
          if (accept_result != PRODIGY_RESULT_OK)
          {
            return accept_result;
          }
          break;
        }
      case PRODIGY_IO_URING_OPERATION_NEURON_SEND:
        {
          prodigy_io_uring_neuron_source *source = NULL;
          prodigy_io_uring_send_item *item = NULL;

          if (index >= reactor->neuron_count)
          {
            return PRODIGY_RESULT_PROTOCOL;
          }
          source = reactor->neurons[index];

          if (generation != source->generation || source->send_in_flight == 0u)
          {
            /* A send of a lost stream: release its bytes. */
            prodigy_io_uring_send_item **link = &source->orphans;
            while (*link != NULL && (*link)->generation != generation)
            {
              link = &(*link)->next;
            }
            if (*link != NULL)
            {
              item = *link;
              *link = item->next;
              prodigy_bytes_free(&item->frame);
              free(item);
            }
            break;
          }

          source->send_in_flight = 0u;
          item = source->send_head;
          if (item == NULL)
          {
            return PRODIGY_RESULT_PROTOCOL;
          }

          if (result < 0)
          {
            if (result == -EAGAIN || result == -EINTR || result == -ECANCELED)
            {
              if (prodigy_io_uring_submit_head_send_after_poll(reactor, index, 1u) != PRODIGY_RESULT_OK)
              {
                return PRODIGY_RESULT_IO;
              }
              break;
            }
            /* Without a listener the stream cannot come back: the failed
             * send is an I/O error, as before re-attach existed. After
             * SHUTDOWN nothing more is reported. */
            if (prodigy_neuron_hub_listener_fd(source->hub) < 0 && source->stopped == 0u)
            {
              errno = -result;
              return PRODIGY_RESULT_IO;
            }
            if (prodigy_io_uring_connection_lost(result))
            {
              /* The recv side sees the end of the stream and re-attaches;
               * nothing queued belongs to the next Neuron. */
              prodigy_io_uring_free_send_list(source->send_head);
              source->send_head = NULL;
              source->send_tail = NULL;
              break;
            }
            errno = -result;
            return PRODIGY_RESULT_IO;
          }

          /* A short send keeps the rest of the frame at the head. */
          item->offset += (size_t)result;
          if (item->offset >= item->frame.size)
          {
            source->send_head = item->next;
            if (source->send_head == NULL)
            {
              source->send_tail = NULL;
            }
            prodigy_bytes_free(&item->frame);
            free(item);
          }
          if (prodigy_io_uring_submit_head_send(reactor, index) != PRODIGY_RESULT_OK)
          {
            return PRODIGY_RESULT_IO;
          }
          break;
        }
      case PRODIGY_IO_URING_OPERATION_WATCH_POLL:
        {
          prodigy_io_uring_watch_op watch;
          int socket_error = 0;
          socklen_t socket_error_size = sizeof(socket_error);

          if (index >= reactor->watch_count || reactor->watches[index].in_use == 0u)
          {
            return PRODIGY_RESULT_PROTOCOL;
          }

          watch = reactor->watches[index];
          prodigy_io_uring_release_watch_slot(reactor, index);

          if (result < 0)
          {
            errno = -result;
            return PRODIGY_RESULT_IO;
          }

          if (watch.poll_mask == POLLOUT)
          {
            if (getsockopt(watch.fd, SOL_SOCKET, SO_ERROR, &socket_error, &socket_error_size) != 0)
            {
              return PRODIGY_RESULT_IO;
            }

            if (socket_error != 0)
            {
              errno = socket_error;
              return PRODIGY_RESULT_IO;
            }
          }

          event->kind = PRODIGY_IO_URING_REACTOR_EVENT_APP;
          event->app_event = watch.app_event;
          return PRODIGY_RESULT_OK;
        }
      case PRODIGY_IO_URING_OPERATION_LINKED_POLL:
        {
          break;
        }
      default:
        {
          return PRODIGY_RESULT_PROTOCOL;
        }
    }
  }
}

static prodigy_io_uring_neuron_source *prodigy_io_uring_handle_source(prodigy_io_uring_neuron_handle *handle)
{
  if (handle == NULL || handle->reactor == NULL || handle->index >= handle->reactor->neuron_count)
  {
    return NULL;
  }
  return handle->reactor->neurons[handle->index];
}

prodigy_result prodigy_io_uring_neuron_ready(
    prodigy_io_uring_neuron_handle *handle)
{
  prodigy_io_uring_neuron_source *source = prodigy_io_uring_handle_source(handle);
  prodigy_result result = PRODIGY_RESULT_OK;

  if (source == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  if (source->ready_sent)
  {
    handle->ready_sent = 1u;
    return PRODIGY_RESULT_OK;
  }

  result = prodigy_io_uring_queue_ready(handle->reactor, handle->index);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  source->ready_sent = 1u;
  handle->ready_sent = 1u;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_io_uring_neuron_runtime_ready(
    prodigy_io_uring_neuron_handle *handle)
{
  prodigy_io_uring_neuron_source *source = prodigy_io_uring_handle_source(handle);
  prodigy_result result = PRODIGY_RESULT_OK;

  if (source == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  if (source->runtime_ready_sent)
  {
    return PRODIGY_RESULT_OK;
  }

  result = prodigy_io_uring_queue_runtime_ready(handle->reactor, handle->index);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }

  source->runtime_ready_sent = 1u;
  return PRODIGY_RESULT_OK;
}

prodigy_result prodigy_io_uring_neuron_report_credential_failing(
    prodigy_io_uring_neuron_handle *handle,
    prodigy_credential_kind kind,
    const uint8_t *name,
    size_t name_length,
    uint64_t generation,
    const uint8_t *reason,
    size_t reason_length)
{
  prodigy_io_uring_neuron_source *source = prodigy_io_uring_handle_source(handle);
  prodigy_result result = PRODIGY_RESULT_OK;

  if (source == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }

  result = prodigy_neuron_hub_latch_credential_failure(
      source->hub,
      kind,
      name,
      name_length,
      generation,
      reason,
      reason_length);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  return prodigy_io_uring_queue_credential_failures(handle->reactor, handle->index);
}

prodigy_result prodigy_io_uring_neuron_declare_pairing_handover(
    prodigy_io_uring_neuron_handle *handle)
{
  prodigy_io_uring_neuron_source *source = prodigy_io_uring_handle_source(handle);

  if (source == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }
  prodigy_neuron_hub_latch_pairing_handover(source->hub);
  return prodigy_io_uring_queue_pairing_handover(handle->reactor, handle->index);
}

prodigy_result prodigy_io_uring_neuron_confirm_pairing_handover(
    prodigy_io_uring_neuron_handle *handle,
    const prodigy_u128 *retiring)
{
  prodigy_io_uring_neuron_source *source = prodigy_io_uring_handle_source(handle);
  prodigy_bytes frames;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (source == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }
  result = prodigy_neuron_hub_build_pairing_handover_confirm_frames(source->hub, retiring, &frames);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  if (source->accepting)
  {
    prodigy_bytes_free(&frames);
    return PRODIGY_RESULT_OK;
  }
  return prodigy_io_uring_queue_send_bytes(handle->reactor, handle->index, &frames, 0u);
}

prodigy_result prodigy_io_uring_neuron_report_cousin_progress(
    prodigy_io_uring_neuron_handle *handle,
    const prodigy_cousin_progress *progress)
{
  prodigy_io_uring_neuron_source *source = prodigy_io_uring_handle_source(handle);
  prodigy_bytes frames;
  prodigy_result result = PRODIGY_RESULT_OK;

  if (source == NULL)
  {
    return PRODIGY_RESULT_ARGUMENT;
  }
  result = prodigy_neuron_hub_build_cousin_progress_frames(source->hub, progress, &frames);
  if (result != PRODIGY_RESULT_OK)
  {
    return result;
  }
  if (source->accepting)
  {
    prodigy_bytes_free(&frames);
    return PRODIGY_RESULT_OK;
  }
  return prodigy_io_uring_queue_send_bytes(handle->reactor, handle->index, &frames, 0u);
}
