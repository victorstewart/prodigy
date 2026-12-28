/* Copyright 2026 Victor Stewart */
/* SPDX-License-Identifier: Apache-2.0 */

/* White-box checks of the C io_uring reactor: the reactor source is included
 * so the test can see its slot tables. */
#include "prodigy_io_uring_reactor.c"

#include <pthread.h>
#include <stdio.h>
#include <sys/un.h>

#ifndef PRODIGY_SDK_FIXTURES_DIR
#define PRODIGY_SDK_FIXTURES_DIR "prodigy/sdk/fixtures"
#endif

static void fail_message(const char *message)
{
  fprintf(stderr, "%s\n", message);
  exit(1);
}

static void expect_true(int condition, const char *message)
{
  if (!condition)
  {
    fail_message(message);
  }
}

static void write_all(int fd, const uint8_t *bytes, size_t size)
{
  size_t offset = 0;
  while (offset < size)
  {
    ssize_t written = write(fd, bytes + offset, size - offset);
    if (written <= 0)
    {
      fail_message("write failed");
    }
    offset += (size_t)written;
  }
}

static void read_all(int fd, uint8_t *bytes, size_t size)
{
  size_t offset = 0;
  while (offset < size)
  {
    ssize_t received = read(fd, bytes + offset, size - offset);
    if (received <= 0)
    {
      fail_message("read failed");
    }
    offset += (size_t)received;
  }
}

/* Reads one whole frame and checks its topic. */
static void expect_frame(int fd, prodigy_container_topic topic, const char *message)
{
  uint8_t header[8];
  uint8_t body[512];
  uint32_t frame_size = 0;

  read_all(fd, header, sizeof(header));
  frame_size = (uint32_t)header[0] | ((uint32_t)header[1] << 8) | ((uint32_t)header[2] << 16) | ((uint32_t)header[3] << 24);
  expect_true(header[7] == 8u && frame_size >= 8u && frame_size - 8u <= sizeof(body), message);
  expect_true((uint16_t)(header[4] | ((uint16_t)header[5] << 8)) == (uint16_t)topic, message);
  read_all(fd, body, frame_size - 8u);
}

static size_t read_fixture(const char *name, uint8_t *bytes, size_t capacity)
{
  char path[1024];
  size_t size = 0;
  FILE *file = NULL;

  snprintf(path, sizeof(path), "%s/%s", PRODIGY_SDK_FIXTURES_DIR, name);
  file = fopen(path, "rb");
  expect_true(file != NULL, "open fixture failed");
  size = fread(bytes, 1, capacity, file);
  expect_true(size > 0 && size < capacity && fclose(file) == 0, "read fixture failed");
  return size;
}

static void write_fixture(int fd, const char *name)
{
  uint8_t bytes[128];
  write_all(fd, bytes, read_fixture(name, bytes, sizeof(bytes)));
}

static void expect_fixture(int fd, const char *name, const char *message)
{
  uint8_t expected[128];
  uint8_t received[128];
  const size_t size = read_fixture(name, expected, sizeof(expected));

  read_all(fd, received, size);
  expect_true(memcmp(received, expected, size) == 0, message);
}

static void append_frame(prodigy_bytes *stream, prodigy_container_topic topic)
{
  prodigy_bytes frame;
  uint8_t *grown = NULL;

  memset(&frame, 0, sizeof(frame));
  expect_true(prodigy_build_message_frame(topic, NULL, 0, &frame) == PRODIGY_RESULT_OK, "build frame failed");
  grown = (uint8_t *)realloc(stream->data, stream->size + frame.size);
  expect_true(grown != NULL, "frame buffer growth failed");
  memcpy(grown + stream->size, frame.data, frame.size);
  stream->data = grown;
  stream->size += frame.size;
  prodigy_bytes_free(&frame);
}

static prodigy_neuron_hub *create_hub(int neuron_fd)
{
  /* The canonical startup fixture, through PRODIGY_PARAMS_FD. */
  char path[1024];
  char fd_text[32];
  char *argv[] = {(char *)"prodigy_io_uring_reactor_selftest", NULL};
  prodigy_neuron_hub_options options;
  prodigy_neuron_hub *hub = NULL;
  int fd = -1;

  snprintf(path, sizeof(path), "%s/startup.container_parameters.full.bin", PRODIGY_SDK_FIXTURES_DIR);
  fd = open(path, O_RDONLY | O_CLOEXEC);
  expect_true(fd >= 0, "open startup fixture failed");
  snprintf(fd_text, sizeof(fd_text), "%d", fd);
  expect_true(setenv("PRODIGY_PARAMS_FD", fd_text, 1) == 0, "setenv failed");
  memset(&options, 0, sizeof(options));
  options.abi_version = PRODIGY_NEURON_HUB_ABI_VERSION;
  options.argc = 1;
  options.argv = argv;
  options.neuron_fd_override = neuron_fd;
  options.preserve_neuron_fd = 1;
  hub = prodigy_neuron_hub_create(NULL, NULL, &options);
  expect_true(hub != NULL, "hub creation failed");
  expect_true(unsetenv("PRODIGY_PARAMS_FD") == 0, "unsetenv failed");
  return hub;
}

/* Run the example with the fixture hub and two local subscription pairings. */
static prodigy_neuron_hub *mesh_hub;
#define prodigy_neuron_hub_create_from_process(callbacks, context, argc, argv) mesh_hub
#define main mesh_example_main
#include "examples/mesh_pingpong.c"
#undef main
#undef prodigy_neuron_hub_create_from_process

static void *run_mesh_subscriber(void *result)
{
  *(int *)result = mesh_example_main(0, NULL);
  return NULL;
}

static void test_mesh_first_pairing(void)
{
  int neuron[2];
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, neuron) == 0, "mesh socketpair failed");
  mesh_pingpong_state state = {.hub = create_hub(neuron[0]), .reactor = prodigy_io_uring_reactor_create(),
                               .role = MESH_PINGPONG_ROLE_SUBSCRIBER, .stream_fd = -1};
  expect_true(mesh_pingpong_begin_dials(&state) == PRODIGY_RESULT_OK, "mesh begin failed");
  prodigy_pairing pair = {.activate = 1, .role = PRODIGY_SERVICE_ROLE_CLIENTS};
  expect_true(mesh_pingpong_handle_subscription_pairing(&state, &pair) == PRODIGY_RESULT_OK &&
              state.deadline == 0, "unrelated pairing started deadline");
  pair.peer_application_name_length = sizeof(mesh_pingpong_advertiser_name) - 1;
  strcpy(pair.peer_application_name, mesh_pingpong_advertiser_name);
  const int64_t start = mesh_pingpong_now_ms();
  expect_true(mesh_pingpong_handle_subscription_pairing(&state, &pair) == PRODIGY_RESULT_OK &&
              state.deadline >= start + 45000, "first pairing did not start deadline");
  state.deadline = start + 1000;
  pair.port++;
  expect_true(mesh_pingpong_handle_subscription_pairing(&state, &pair) == PRODIGY_RESULT_OK &&
              state.deadline == start + 1000, "replacement reset deadline");
  free(state.targets);
  prodigy_io_uring_reactor_destroy(state.reactor);
  prodigy_neuron_hub_destroy(state.hub);
  close(state.dial_fd);
  close(state.timer_fd);
  close(neuron[0]);
  close(neuron[1]);
}

enum mesh_failure { MESH_DIAL_TIMEOUT, MESH_SILENT, MESH_CLOSED, MESH_WRONG_REPLY, MESH_WRONG_ROUND };

static void test_mesh_retry(enum mesh_failure failure)
{
  int neuron[2];
  int listeners[2];
  struct sockaddr_in6 address = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
  socklen_t size = sizeof(address);
  int first = -1;
  pthread_t thread;
  int result = -1;

  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, neuron) == 0, "mesh socketpair failed");
  mesh_hub = create_hub(neuron[0]);
  prodigy_container_parameters *parameters = (prodigy_container_parameters *)prodigy_neuron_hub_parameters(mesh_hub);
  parameters->own_service_count = 0;
  parameters->private6.address.is_ipv6 = 1;
  memcpy(parameters->private6.address.bytes, &in6addr_loopback, sizeof(in6addr_loopback));
  free(parameters->subscription_pairings);
  parameters->subscription_pairings = calloc(2, sizeof(prodigy_pairing));
  expect_true(parameters->subscription_pairings != NULL, "mesh pairing allocation failed");
  parameters->subscription_pairing_count = 2;

  for (int i = 0; i < 2; ++i)
  {
    address.sin6_port = 0;
    listeners[i] = socket(AF_INET6, SOCK_STREAM, 0);
    expect_true(listeners[i] >= 0 && bind(listeners[i], (struct sockaddr *)&address, size) == 0 &&
                getsockname(listeners[i], (struct sockaddr *)&address, &size) == 0 &&
                listen(listeners[i], 0) == 0, "mesh listen failed");
    if (i == 0 && failure == MESH_DIAL_TIMEOUT)
    {
      /* Linux queues one connection even with backlog zero. Leave it there
       * so the first dial gets no SYN-ACK. */
      first = socket(AF_INET6, SOCK_STREAM, 0);
      expect_true(connect(first, (struct sockaddr *)&address, size) == 0, "fill first listener failed");
    }
    prodigy_pairing *pair = &parameters->subscription_pairings[i];
    pair->activate = 1;
    pair->role = PRODIGY_SERVICE_ROLE_CLIENTS;
    pair->port = ntohs(address.sin6_port);
    pair->secret.bytes[0] = (uint8_t)(i + 1);
    memcpy(pair->address.bytes, &in6addr_loopback, sizeof(in6addr_loopback));
    pair->peer_application_name_length = sizeof(mesh_pingpong_advertiser_name) - 1;
    strcpy(pair->peer_application_name, mesh_pingpong_advertiser_name);
  }

  struct pollfd second = {.fd = listeners[1], .events = POLLIN};
  expect_true(pthread_create(&thread, NULL, run_mesh_subscriber, &result) == 0, "mesh thread failed");
  uint8_t ping[7];
  if (failure != MESH_DIAL_TIMEOUT)
  {
    struct pollfd incoming = {.fd = listeners[0], .events = POLLIN};
    expect_true(poll(&incoming, 1, 3000) == 1, "missing first dial");
    first = accept(listeners[0], NULL, NULL);
    read_all(first, ping, sizeof(ping));
    expect_true(memcmp(ping, "ping 1\n", sizeof(ping)) == 0, "first ping missing");
    if (failure == MESH_CLOSED)
    {
      shutdown(first, SHUT_WR);
    }
    else if (failure == MESH_WRONG_REPLY || failure == MESH_WRONG_ROUND)
    {
      const char *reply = failure == MESH_WRONG_REPLY ? "oops 1\n" : "pong 3\n";
      write_all(first, (const uint8_t *)reply, strlen(reply));
    }
  }
  if (failure == MESH_DIAL_TIMEOUT || failure == MESH_SILENT)
  {
    expect_true(poll(&second, 1, 1500) == 0, "skipped first dial or timed out early");
  }
  const int wait_ms = failure == MESH_WRONG_REPLY || failure == MESH_WRONG_ROUND ? 1000 : 3000;
  expect_true(poll(&second, 1, wait_ms) == 1, "subscriber did not try second pairing");
  int peer = accept(listeners[1], NULL, NULL);
  for (unsigned round = 1; round <= mesh_pingpong_rounds; ++round)
  {
    read_all(peer, ping, sizeof(ping));
    expect_true(memcmp(ping, "ping ", 5) == 0 && ping[5] == '0' + round && ping[6] == '\n',
                "replacement ping missing");
    ping[1] = 'o';
    write_all(peer, ping, sizeof(ping));
  }
  expect_frame(neuron[1], PRODIGY_CONTAINER_TOPIC_RUNTIME_READY, "mesh runtimeReady missing");
  expect_frame(neuron[1], PRODIGY_CONTAINER_TOPIC_STATISTICS, "first pairing statistic missing");
  expect_frame(neuron[1], PRODIGY_CONTAINER_TOPIC_STATISTICS, "second pairing statistic missing");
  expect_frame(neuron[1], PRODIGY_CONTAINER_TOPIC_HEALTHY, "replacement did not reach ready");
  write_fixture(neuron[1], "frame.stop.empty.bin");
  expect_true(pthread_join(thread, NULL) == 0 && result == 0, "mesh subscriber failed");
  close(peer);
  close(first);
  close(listeners[0]);
  close(listeners[1]);
  close(neuron[0]);
  close(neuron[1]);
}

/* More watches than the 64-entry ring holds are armed without an error, and
 * completed watch slots are reused. */
static void test_watch_slots(void)
{
  prodigy_io_uring_reactor *reactor = prodigy_io_uring_reactor_create();
  prodigy_io_uring_reactor_event event;
  int pipe_fds[2] = {-1, -1};
  size_t round = 0;
  size_t index = 0;
  uint8_t byte = 1u;

  expect_true(reactor != NULL, "reactor creation failed");
  expect_true(pipe(pipe_fds) == 0, "pipe failed");
  write_all(pipe_fds[1], &byte, 1u);
  for (round = 0; round < 3u; round += 1u)
  {
    uint64_t seen = 0;
    for (index = 0; index < 100u; index += 1u)
    {
      expect_true(
          prodigy_io_uring_reactor_once_readable(reactor, pipe_fds[0], 1000u + index) == PRODIGY_RESULT_OK,
          "arming a watch past the ring size failed");
    }
    for (index = 0; index < 100u; index += 1u)
    {
      expect_true(prodigy_io_uring_reactor_next(reactor, &event) == PRODIGY_RESULT_OK, "watch completion failed");
      expect_true(event.kind == PRODIGY_IO_URING_REACTOR_EVENT_APP && event.app_event >= 1000u && event.app_event < 1100u, "unexpected watch event");
      seen += event.app_event;
    }
    expect_true(seen == 100u * 1000u + 4950u, "a watch event was lost or repeated");
    expect_true(reactor->watch_count == 100u, "completed watch slots were not reused");
  }
  prodigy_io_uring_reactor_destroy(reactor);
  expect_true(close(pipe_fds[0]) == 0 && close(pipe_fds[1]) == 0, "pipe close failed");
}

typedef struct reactor_thread_state {
  prodigy_io_uring_reactor *reactor;
  int shutdown_events;
  int closed_events;
  prodigy_result result;
} reactor_thread_state;

static void *run_reactor(void *argument)
{
  reactor_thread_state *state = (reactor_thread_state *)argument;
  prodigy_io_uring_reactor_event event;

  while (1)
  {
    state->result = prodigy_io_uring_reactor_next(state->reactor, &event);
    if (state->result != PRODIGY_RESULT_OK)
    {
      return NULL;
    }
    if (event.kind == PRODIGY_IO_URING_REACTOR_EVENT_NEURON && event.neuron_event == PRODIGY_IO_URING_NEURON_EVENT_SHUTDOWN)
    {
      /* Shutdown is the last Neuron event. */
      state->shutdown_events += 1;
      return NULL;
    }
    if (event.kind == PRODIGY_IO_URING_REACTOR_EVENT_NEURON && event.neuron_event == PRODIGY_IO_URING_NEURON_EVENT_CLOSED)
    {
      state->closed_events += 1;
      return NULL;
    }
  }
}

/* After SHUTDOWN the reactor still sends what was queued before it (the
 * reply to the ping ahead of stop) but neither reads the Neuron stream nor
 * reports anything else for it: two app events in a row come back, and the
 * ping behind stop is never answered. */
static void expect_no_neuron_events_after_shutdown(prodigy_io_uring_reactor *reactor, int neuron)
{
  prodigy_io_uring_reactor_event event;
  int pipe_fds[2] = {-1, -1};
  uint8_t byte = 1u;
  int round = 0;

  expect_true(pipe(pipe_fds) == 0, "pipe failed");
  write_all(pipe_fds[1], &byte, 1u);
  for (round = 0; round < 2; round += 1)
  {
    usleep(50000);
    expect_true(prodigy_io_uring_reactor_once_readable(reactor, pipe_fds[0], 77u) == PRODIGY_RESULT_OK, "watch failed");
    expect_true(prodigy_io_uring_reactor_next(reactor, &event) == PRODIGY_RESULT_OK, "next after shutdown failed");
    expect_true(event.kind == PRODIGY_IO_URING_REACTOR_EVENT_APP && event.app_event == 77u, "neuron event after shutdown");
  }
  expect_frame(neuron, PRODIGY_CONTAINER_TOPIC_PING, "ping ahead of stop unanswered");
  usleep(100000);
  expect_true(recv(neuron, &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN, "reactor answered a frame behind stop");
  expect_true(close(pipe_fds[0]) == 0 && close(pipe_fds[1]) == 0, "pipe close failed");
}

/* Thousands of replies through a tiny socket buffer arrive whole and in
 * order; a restarted Neuron is accepted on the listener and hears ready and
 * runtimeReady again; SHUTDOWN is the last Neuron event: the frame behind
 * stop is not read and the end of the stream is not reported. */
static void test_neuron_stream(void)
{
  enum { ping_count = 4000 };
  reactor_thread_state state;
  prodigy_io_uring_neuron_handle handle;
  prodigy_neuron_hub *hub = NULL;
  prodigy_bytes stream;
  struct sockaddr_un address;
  char directory[] = "/tmp/prodigy-c-reactor-XXXXXX";
  char fd_text[32];
  pthread_t thread;
  int sockets[2] = {-1, -1};
  int listener = -1;
  int neuron = -1;
  int small = 1024;
  size_t index = 0;

  memset(&state, 0, sizeof(state));
  memset(&stream, 0, sizeof(stream));
  expect_true(mkdtemp(directory) != NULL, "mkdtemp failed");
  memset(&address, 0, sizeof(address));
  address.sun_family = AF_UNIX;
  snprintf(address.sun_path, sizeof(address.sun_path), "%s/neuron.sock", directory);
  listener = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(listener >= 0 && bind(listener, (const struct sockaddr *)&address, sizeof(address)) == 0 && listen(listener, 4) == 0, "listener failed");
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair failed");
  expect_true(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0, "SO_SNDBUF failed");
  expect_true(setsockopt(sockets[1], SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)) == 0, "SO_RCVBUF failed");

  snprintf(fd_text, sizeof(fd_text), "%d", listener);
  expect_true(setenv("PRODIGY_NEURON_LISTENER_FD", fd_text, 1) == 0, "listener setenv failed");
  hub = create_hub(sockets[0]);
  expect_true(unsetenv("PRODIGY_NEURON_LISTENER_FD") == 0, "listener unsetenv failed");

  state.reactor = prodigy_io_uring_reactor_create();
  expect_true(state.reactor != NULL, "reactor creation failed");
  expect_true(prodigy_io_uring_reactor_attach_neuron(state.reactor, hub, 0u, &handle) == PRODIGY_RESULT_OK, "attach failed");
  expect_true(prodigy_io_uring_neuron_runtime_ready(&handle) == PRODIGY_RESULT_OK, "runtime ready failed");
  expect_true(prodigy_io_uring_neuron_ready(&handle) == PRODIGY_RESULT_OK, "ready failed");
  expect_true(prodigy_io_uring_neuron_runtime_ready(&handle) == PRODIGY_RESULT_OK, "repeated runtime ready failed");
  expect_true(pthread_create(&thread, NULL, run_reactor, &state) == 0, "reactor thread failed");

  expect_frame(sockets[1], PRODIGY_CONTAINER_TOPIC_RUNTIME_READY, "runtimeReady not sent");
  expect_frame(sockets[1], PRODIGY_CONTAINER_TOPIC_HEALTHY, "ready not sent after runtimeReady");

  for (index = 0; index < ping_count; index += 1u)
  {
    append_frame(&stream, PRODIGY_CONTAINER_TOPIC_PING);
  }
  write_all(sockets[1], stream.data, stream.size);
  prodigy_bytes_free(&stream);
  /* Let the replies back up against the tiny buffers before reading. */
  usleep(200000);
  for (index = 0; index < ping_count; index += 1u)
  {
    expect_frame(sockets[1], PRODIGY_CONTAINER_TOPIC_PING, "ping reply lost, torn or reordered");
  }

  /* The Neuron restarts. */
  expect_true(close(sockets[1]) == 0, "close neuron stream failed");
  sockets[1] = -1;
  neuron = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(neuron >= 0 && connect(neuron, (const struct sockaddr *)&address, sizeof(address)) == 0, "reconnect failed");
  expect_frame(neuron, PRODIGY_CONTAINER_TOPIC_HEALTHY, "ready not replayed on the new Neuron");
  expect_frame(neuron, PRODIGY_CONTAINER_TOPIC_RUNTIME_READY, "runtimeReady not replayed on the new Neuron");

  append_frame(&stream, PRODIGY_CONTAINER_TOPIC_PING);
  append_frame(&stream, PRODIGY_CONTAINER_TOPIC_STOP);
  append_frame(&stream, PRODIGY_CONTAINER_TOPIC_PING);
  write_all(neuron, stream.data, stream.size);
  prodigy_bytes_free(&stream);
  expect_true(pthread_join(thread, NULL) == 0, "reactor thread join failed");
  expect_true(state.result == PRODIGY_RESULT_OK, "reactor failed");
  expect_true(state.shutdown_events == 1 && state.closed_events == 0, "unexpected neuron events");
  expect_true(shutdown(neuron, SHUT_WR) == 0, "neuron shutdown failed");
  expect_no_neuron_events_after_shutdown(state.reactor, neuron);

  prodigy_io_uring_reactor_destroy(state.reactor);
  prodigy_neuron_hub_destroy(hub);
  expect_true(close(neuron) == 0 && close(sockets[0]) == 0 && close(listener) == 0, "close failed");
  expect_true(unlink(address.sun_path) == 0 && rmdir(directory) == 0, "path cleanup failed");
}

/* A frame queued while waiting for the restarted Neuron goes out after the
 * replay of ready and runtimeReady. */
static void test_disconnected_frames_follow_replay(void)
{
  reactor_thread_state state;
  prodigy_io_uring_neuron_handle handle;
  prodigy_io_uring_reactor_event event;
  prodigy_neuron_hub *hub = NULL;
  prodigy_bytes stream;
  prodigy_bytes statistics;
  struct sockaddr_un address;
  char directory[] = "/tmp/prodigy-c-reactor-queue-XXXXXX";
  char fd_text[32];
  pthread_t thread;
  uint8_t payload[16] = {1u};
  uint8_t byte = 1u;
  int sockets[2] = {-1, -1};
  int pipe_fds[2] = {-1, -1};
  int listener = -1;
  int neuron = -1;
  int round = 0;

  memset(&state, 0, sizeof(state));
  memset(&stream, 0, sizeof(stream));
  memset(&statistics, 0, sizeof(statistics));
  expect_true(mkdtemp(directory) != NULL, "mkdtemp failed");
  memset(&address, 0, sizeof(address));
  address.sun_family = AF_UNIX;
  snprintf(address.sun_path, sizeof(address.sun_path), "%s/neuron.sock", directory);
  listener = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(listener >= 0 && bind(listener, (const struct sockaddr *)&address, sizeof(address)) == 0 && listen(listener, 4) == 0, "listener failed");
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair failed");
  expect_true(pipe(pipe_fds) == 0, "pipe failed");
  write_all(pipe_fds[1], &byte, 1u);

  snprintf(fd_text, sizeof(fd_text), "%d", listener);
  expect_true(setenv("PRODIGY_NEURON_LISTENER_FD", fd_text, 1) == 0, "listener setenv failed");
  hub = create_hub(sockets[0]);
  expect_true(unsetenv("PRODIGY_NEURON_LISTENER_FD") == 0, "listener unsetenv failed");
  state.reactor = prodigy_io_uring_reactor_create();
  expect_true(state.reactor != NULL, "reactor creation failed");
  expect_true(prodigy_io_uring_reactor_attach_neuron(state.reactor, hub, 0u, &handle) == PRODIGY_RESULT_OK, "attach failed");
  expect_true(prodigy_io_uring_neuron_ready(&handle) == PRODIGY_RESULT_OK, "ready failed");
  expect_true(prodigy_io_uring_neuron_runtime_ready(&handle) == PRODIGY_RESULT_OK, "runtime ready failed");

  /* The Neuron goes away; turn the reactor until it waits on the listener. */
  expect_true(close(sockets[1]) == 0, "close neuron stream failed");
  sockets[1] = -1;
  for (round = 0; round < 20 && state.reactor->neurons[0]->accepting == 0u; round += 1)
  {
    usleep(20000);
    expect_true(prodigy_io_uring_reactor_once_readable(state.reactor, pipe_fds[0], 5u) == PRODIGY_RESULT_OK, "watch failed");
    expect_true(prodigy_io_uring_reactor_next(state.reactor, &event) == PRODIGY_RESULT_OK, "next while disconnecting failed");
  }
  expect_true(state.reactor->neurons[0]->accepting == 1u, "reactor did not wait on the listener");

  /* A frame queued while disconnected. */
  expect_true(prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_STATISTICS, payload, sizeof(payload), &statistics) == PRODIGY_RESULT_OK, "statistics frame failed");
  expect_true(prodigy_io_uring_queue_send_bytes(state.reactor, 0u, &statistics, 0u) == PRODIGY_RESULT_OK, "queue while disconnected failed");
  /* The hub's own calls: an acknowledgement is held as well, and a signal is
   * left to the replay. */
  expect_true(prodigy_neuron_hub_acknowledge_credentials_refresh(hub) == PRODIGY_RESULT_OK, "direct call while disconnected failed");
  expect_true(prodigy_neuron_hub_signal_ready(hub) == PRODIGY_RESULT_OK, "direct ready while disconnected failed");

  expect_true(pthread_create(&thread, NULL, run_reactor, &state) == 0, "reactor thread failed");
  neuron = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(neuron >= 0 && connect(neuron, (const struct sockaddr *)&address, sizeof(address)) == 0, "reconnect failed");
  expect_frame(neuron, PRODIGY_CONTAINER_TOPIC_HEALTHY, "ready not replayed first");
  expect_frame(neuron, PRODIGY_CONTAINER_TOPIC_RUNTIME_READY, "runtimeReady not replayed second");
  expect_frame(neuron, PRODIGY_CONTAINER_TOPIC_STATISTICS, "frame queued while disconnected not sent after the replay");
  expect_frame(neuron, PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH, "direct call while disconnected not sent after the replay");

  append_frame(&stream, PRODIGY_CONTAINER_TOPIC_STOP);
  write_all(neuron, stream.data, stream.size);
  prodigy_bytes_free(&stream);
  expect_true(pthread_join(thread, NULL) == 0, "reactor thread join failed");
  expect_true(state.result == PRODIGY_RESULT_OK && state.shutdown_events == 1, "stop not reported");
  usleep(100000);
  expect_true(recv(neuron, &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN, "a signal was written twice");

  prodigy_io_uring_reactor_destroy(state.reactor);
  prodigy_neuron_hub_destroy(hub);
  expect_true(close(neuron) == 0 && close(sockets[0]) == 0 && close(listener) == 0, "close failed");
  expect_true(close(pipe_fds[0]) == 0 && close(pipe_fds[1]) == 0, "pipe close failed");
  expect_true(unlink(address.sun_path) == 0 && rmdir(directory) == 0, "path cleanup failed");
}

/* Without a listener a lost stream is final, and only a clean end of stream
 * is CLOSED: a reset on the read side, or a send that hits a gone Neuron,
 * is PRODIGY_RESULT_IO, as it was before re-attach existed. */
static void test_lost_stream_without_listener_is_an_error(void)
{
  prodigy_io_uring_reactor *reactor = NULL;
  prodigy_io_uring_neuron_handle handle;
  prodigy_io_uring_reactor_event event;
  prodigy_neuron_hub *hub = NULL;
  prodigy_result result = PRODIGY_RESULT_OK;
  uint8_t unread[16] = {0};
  uint8_t byte = 1u;
  int sockets[2] = {-1, -1};
  int pipe_fds[2] = {-1, -1};
  int saw_io = 0;
  int round = 0;

  expect_true(unsetenv("PRODIGY_NEURON_LISTENER_FD") == 0, "listener unsetenv failed");

  /* A reset: the Neuron closes with bytes it never read. */
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair failed");
  hub = create_hub(sockets[0]);
  reactor = prodigy_io_uring_reactor_create();
  expect_true(reactor != NULL, "reactor creation failed");
  expect_true(prodigy_io_uring_reactor_attach_neuron(reactor, hub, 0u, &handle) == PRODIGY_RESULT_OK, "attach failed");
  write_all(sockets[0], unread, sizeof(unread));
  expect_true(close(sockets[1]) == 0, "close neuron failed");
  memset(&event, 0, sizeof(event));
  result = prodigy_io_uring_reactor_next(reactor, &event);
  expect_true(result == PRODIGY_RESULT_IO, "a reset without a listener was not an I/O error");
  prodigy_io_uring_reactor_destroy(reactor);
  prodigy_neuron_hub_destroy(hub);
  expect_true(close(sockets[0]) == 0, "close failed");

  /* A failed send: the Neuron stops reading, so the ready frame hits EPIPE
   * while the read side stays open. */
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair failed");
  expect_true(pipe(pipe_fds) == 0, "pipe failed");
  write_all(pipe_fds[1], &byte, 1u);
  hub = create_hub(sockets[0]);
  reactor = prodigy_io_uring_reactor_create();
  expect_true(reactor != NULL, "reactor creation failed");
  expect_true(prodigy_io_uring_reactor_attach_neuron(reactor, hub, 0u, &handle) == PRODIGY_RESULT_OK, "attach failed");
  expect_true(shutdown(sockets[1], SHUT_RD) == 0, "neuron shutdown failed");
  expect_true(prodigy_io_uring_neuron_ready(&handle) == PRODIGY_RESULT_OK, "ready failed");
  for (round = 0; round < 3 && saw_io == 0; round += 1)
  {
    usleep(20000);
    expect_true(prodigy_io_uring_reactor_once_readable(reactor, pipe_fds[0], 9u) == PRODIGY_RESULT_OK, "watch failed");
    memset(&event, 0, sizeof(event));
    result = prodigy_io_uring_reactor_next(reactor, &event);
    if (result == PRODIGY_RESULT_IO)
    {
      saw_io = 1;
      break;
    }
    expect_true(result == PRODIGY_RESULT_OK && event.kind == PRODIGY_IO_URING_REACTOR_EVENT_APP, "unexpected event while the send failed");
  }
  expect_true(saw_io, "a failed send without a listener was not an I/O error");
  prodigy_io_uring_reactor_destroy(reactor);
  prodigy_neuron_hub_destroy(hub);
  expect_true(close(sockets[0]) == 0 && close(sockets[1]) == 0, "close failed");
  expect_true(close(pipe_fds[0]) == 0 && close(pipe_fds[1]) == 0, "pipe close failed");
}

/* While waiting for the restarted Neuron the reactor holds at most
 * PRODIGY_HELD_FRAME_BYTES_MAX bytes of frames for it; a frame that would
 * pass the bound is refused whole with PRODIGY_RESULT_IO (ENOBUFS), and the
 * held frames still reach the new Neuron after the replay. */
static void test_held_frames_are_bounded(void)
{
  reactor_thread_state state;
  prodigy_io_uring_neuron_handle handle;
  prodigy_io_uring_reactor_event event;
  prodigy_neuron_hub *hub = NULL;
  prodigy_bytes stream;
  prodigy_bytes large;
  prodigy_bytes statistics;
  struct sockaddr_un address;
  char directory[] = "/tmp/prodigy-c-reactor-bound-XXXXXX";
  char fd_text[32];
  pthread_t thread;
  uint8_t payload[16] = {1u};
  uint8_t header[8];
  uint8_t *body = NULL;
  uint8_t *large_payload = NULL;
  uint32_t frame_size = 0;
  uint8_t byte = 1u;
  int sockets[2] = {-1, -1};
  int pipe_fds[2] = {-1, -1};
  int listener = -1;
  int neuron = -1;
  int round = 0;
  size_t large_payload_size = (size_t)PRODIGY_HELD_FRAME_BYTES_MAX - 32u;
  prodigy_result result = PRODIGY_RESULT_OK;

  memset(&state, 0, sizeof(state));
  memset(&stream, 0, sizeof(stream));
  memset(&large, 0, sizeof(large));
  memset(&statistics, 0, sizeof(statistics));
  expect_true(mkdtemp(directory) != NULL, "mkdtemp failed");
  memset(&address, 0, sizeof(address));
  address.sun_family = AF_UNIX;
  snprintf(address.sun_path, sizeof(address.sun_path), "%s/neuron.sock", directory);
  listener = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(listener >= 0 && bind(listener, (const struct sockaddr *)&address, sizeof(address)) == 0 && listen(listener, 4) == 0, "listener failed");
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair failed");
  expect_true(pipe(pipe_fds) == 0, "pipe failed");
  write_all(pipe_fds[1], &byte, 1u);

  snprintf(fd_text, sizeof(fd_text), "%d", listener);
  expect_true(setenv("PRODIGY_NEURON_LISTENER_FD", fd_text, 1) == 0, "listener setenv failed");
  hub = create_hub(sockets[0]);
  expect_true(unsetenv("PRODIGY_NEURON_LISTENER_FD") == 0, "listener unsetenv failed");
  state.reactor = prodigy_io_uring_reactor_create();
  expect_true(state.reactor != NULL, "reactor creation failed");
  expect_true(prodigy_io_uring_reactor_attach_neuron(state.reactor, hub, 0u, &handle) == PRODIGY_RESULT_OK, "attach failed");
  expect_true(prodigy_io_uring_neuron_ready(&handle) == PRODIGY_RESULT_OK, "ready failed");

  expect_true(close(sockets[1]) == 0, "close neuron stream failed");
  sockets[1] = -1;
  for (round = 0; round < 20 && state.reactor->neurons[0]->accepting == 0u; round += 1)
  {
    usleep(20000);
    expect_true(prodigy_io_uring_reactor_once_readable(state.reactor, pipe_fds[0], 5u) == PRODIGY_RESULT_OK, "watch failed");
    expect_true(prodigy_io_uring_reactor_next(state.reactor, &event) == PRODIGY_RESULT_OK, "next while disconnecting failed");
  }
  expect_true(state.reactor->neurons[0]->accepting == 1u, "reactor did not wait on the listener");

  /* One frame that fills the bound exactly is held. */
  large_payload = (uint8_t *)calloc(1, large_payload_size);
  expect_true(large_payload != NULL, "payload allocation failed");
  expect_true(prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_STATISTICS, large_payload, large_payload_size, &large) == PRODIGY_RESULT_OK, "large frame failed");
  free(large_payload);
  expect_true(large.size <= (size_t)PRODIGY_HELD_FRAME_BYTES_MAX && large.size + 32u > (size_t)PRODIGY_HELD_FRAME_BYTES_MAX, "large frame size");
  expect_true(prodigy_io_uring_queue_send_bytes(state.reactor, 0u, &large, 0u) == PRODIGY_RESULT_OK, "a frame within the bound was refused");

  /* The next one would pass it: refused whole, nothing of it kept. */
  expect_true(prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_STATISTICS, payload, sizeof(payload), &statistics) == PRODIGY_RESULT_OK, "statistics frame failed");
  errno = 0;
  result = prodigy_io_uring_queue_send_bytes(state.reactor, 0u, &statistics, 0u);
  expect_true(result == PRODIGY_RESULT_IO && errno == ENOBUFS, "a frame past the held bound was accepted");
  expect_true(statistics.data == NULL && statistics.size == 0u, "a refused frame was not released");
  expect_true(state.reactor->neurons[0]->send_head != NULL && state.reactor->neurons[0]->send_head == state.reactor->neurons[0]->send_tail, "a refused frame was held");

  expect_true(pthread_create(&thread, NULL, run_reactor, &state) == 0, "reactor thread failed");
  neuron = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(neuron >= 0 && connect(neuron, (const struct sockaddr *)&address, sizeof(address)) == 0, "reconnect failed");
  expect_frame(neuron, PRODIGY_CONTAINER_TOPIC_HEALTHY, "ready not replayed first");
  read_all(neuron, header, sizeof(header));
  frame_size = (uint32_t)header[0] | ((uint32_t)header[1] << 8) | ((uint32_t)header[2] << 16) | ((uint32_t)header[3] << 24);
  expect_true((uint16_t)(header[4] | ((uint16_t)header[5] << 8)) == (uint16_t)PRODIGY_CONTAINER_TOPIC_STATISTICS, "held frame not sent after the replay");
  body = (uint8_t *)malloc(frame_size - 8u);
  expect_true(body != NULL, "body allocation failed");
  read_all(neuron, body, frame_size - 8u);
  free(body);
  /* Once delivered the held bytes no longer count. */
  expect_true(state.reactor->neurons[0]->held_bytes == 0u, "held bytes not released after the new Neuron took them");

  append_frame(&stream, PRODIGY_CONTAINER_TOPIC_STOP);
  write_all(neuron, stream.data, stream.size);
  prodigy_bytes_free(&stream);
  expect_true(pthread_join(thread, NULL) == 0, "reactor thread join failed");
  expect_true(state.result == PRODIGY_RESULT_OK && state.shutdown_events == 1, "stop not reported");

  prodigy_io_uring_reactor_destroy(state.reactor);
  prodigy_neuron_hub_destroy(hub);
  expect_true(close(neuron) == 0 && close(sockets[0]) == 0 && close(listener) == 0, "close failed");
  expect_true(close(pipe_fds[0]) == 0 && close(pipe_fds[1]) == 0, "pipe close failed");
  expect_true(unlink(address.sun_path) == 0 && rmdir(directory) == 0, "path cleanup failed");
}

/* Ready and runtimeReady signalled while the reactor waits for a restarted
 * Neuron are written once, by the replay, ahead of a held frame; nothing
 * is written twice. */
static void test_signals_while_disconnected_are_not_duplicated(void)
{
  reactor_thread_state state;
  prodigy_io_uring_neuron_handle handle;
  prodigy_io_uring_reactor_event event;
  prodigy_neuron_hub *hub = NULL;
  prodigy_bytes stream;
  prodigy_bytes statistics;
  struct sockaddr_un address;
  char directory[] = "/tmp/prodigy-c-reactor-dedup-XXXXXX";
  char fd_text[32];
  pthread_t thread;
  uint8_t payload[16] = {1u};
  uint8_t byte = 1u;
  int sockets[2] = {-1, -1};
  int pipe_fds[2] = {-1, -1};
  int listener = -1;
  int neuron = -1;
  int round = 0;

  memset(&state, 0, sizeof(state));
  memset(&stream, 0, sizeof(stream));
  memset(&statistics, 0, sizeof(statistics));
  expect_true(mkdtemp(directory) != NULL, "mkdtemp failed");
  memset(&address, 0, sizeof(address));
  address.sun_family = AF_UNIX;
  snprintf(address.sun_path, sizeof(address.sun_path), "%s/neuron.sock", directory);
  listener = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(listener >= 0 && bind(listener, (const struct sockaddr *)&address, sizeof(address)) == 0 && listen(listener, 4) == 0, "listener failed");
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair failed");
  expect_true(pipe(pipe_fds) == 0, "pipe failed");
  write_all(pipe_fds[1], &byte, 1u);

  snprintf(fd_text, sizeof(fd_text), "%d", listener);
  expect_true(setenv("PRODIGY_NEURON_LISTENER_FD", fd_text, 1) == 0, "listener setenv failed");
  hub = create_hub(sockets[0]);
  expect_true(unsetenv("PRODIGY_NEURON_LISTENER_FD") == 0, "listener unsetenv failed");
  state.reactor = prodigy_io_uring_reactor_create();
  expect_true(state.reactor != NULL, "reactor creation failed");
  expect_true(prodigy_io_uring_reactor_attach_neuron(state.reactor, hub, 0u, &handle) == PRODIGY_RESULT_OK, "attach failed");

  expect_true(close(sockets[1]) == 0, "close neuron stream failed");
  sockets[1] = -1;
  for (round = 0; round < 20 && state.reactor->neurons[0]->accepting == 0u; round += 1)
  {
    usleep(20000);
    expect_true(prodigy_io_uring_reactor_once_readable(state.reactor, pipe_fds[0], 5u) == PRODIGY_RESULT_OK, "watch failed");
    expect_true(prodigy_io_uring_reactor_next(state.reactor, &event) == PRODIGY_RESULT_OK, "next while disconnecting failed");
  }
  expect_true(state.reactor->neurons[0]->accepting == 1u, "reactor did not wait on the listener");

  /* Signalled for the first time while disconnected, then a held frame. */
  expect_true(prodigy_io_uring_neuron_ready(&handle) == PRODIGY_RESULT_OK, "ready failed");
  expect_true(prodigy_io_uring_neuron_runtime_ready(&handle) == PRODIGY_RESULT_OK, "runtime ready failed");
  expect_true(prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_STATISTICS, payload, sizeof(payload), &statistics) == PRODIGY_RESULT_OK, "statistics frame failed");
  expect_true(prodigy_io_uring_queue_send_bytes(state.reactor, 0u, &statistics, 0u) == PRODIGY_RESULT_OK, "queue while disconnected failed");

  expect_true(pthread_create(&thread, NULL, run_reactor, &state) == 0, "reactor thread failed");
  neuron = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(neuron >= 0 && connect(neuron, (const struct sockaddr *)&address, sizeof(address)) == 0, "reconnect failed");
  expect_frame(neuron, PRODIGY_CONTAINER_TOPIC_HEALTHY, "ready not replayed first");
  expect_frame(neuron, PRODIGY_CONTAINER_TOPIC_RUNTIME_READY, "runtimeReady not replayed second");
  expect_frame(neuron, PRODIGY_CONTAINER_TOPIC_STATISTICS, "held frame not sent after the replay");

  append_frame(&stream, PRODIGY_CONTAINER_TOPIC_STOP);
  write_all(neuron, stream.data, stream.size);
  prodigy_bytes_free(&stream);
  expect_true(pthread_join(thread, NULL) == 0, "reactor thread join failed");
  expect_true(state.result == PRODIGY_RESULT_OK && state.shutdown_events == 1, "stop not reported");
  usleep(100000);
  expect_true(recv(neuron, &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN, "a signal was written twice");

  prodigy_io_uring_reactor_destroy(state.reactor);
  prodigy_neuron_hub_destroy(hub);
  expect_true(close(neuron) == 0 && close(sockets[0]) == 0 && close(listener) == 0, "close failed");
  expect_true(close(pipe_fds[0]) == 0 && close(pipe_fds[1]) == 0, "pipe close failed");
  expect_true(unlink(address.sun_path) == 0 && rmdir(directory) == 0, "path cleanup failed");
}

/* The pairing handover declaration goes out after each Neuron's pong. A
 * confirmation while the reactor waits for a restarted Neuron is not sent. */
static void test_pairing_handover(void)
{
  const prodigy_u128 retiring = {{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}};
  const prodigy_u128 zero = {{0}};
  reactor_thread_state state;
  prodigy_io_uring_neuron_handle handle;
  prodigy_io_uring_reactor_event event;
  prodigy_neuron_hub *hub = NULL;
  prodigy_bytes stream;
  struct sockaddr_un address;
  char directory[] = "/tmp/prodigy-c-reactor-handover-XXXXXX";
  char fd_text[32];
  pthread_t thread;
  uint8_t byte = 1u;
  int sockets[2] = {-1, -1};
  int pipe_fds[2] = {-1, -1};
  int listener = -1;
  int neuron = -1;
  int round = 0;

  memset(&state, 0, sizeof(state));
  memset(&stream, 0, sizeof(stream));
  expect_true(mkdtemp(directory) != NULL, "mkdtemp failed");
  memset(&address, 0, sizeof(address));
  address.sun_family = AF_UNIX;
  snprintf(address.sun_path, sizeof(address.sun_path), "%s/neuron.sock", directory);
  listener = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(listener >= 0 && bind(listener, (const struct sockaddr *)&address, sizeof(address)) == 0 && listen(listener, 4) == 0, "listener failed");
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair failed");
  expect_true(pipe(pipe_fds) == 0, "pipe failed");
  write_all(pipe_fds[1], &byte, 1u);

  snprintf(fd_text, sizeof(fd_text), "%d", listener);
  expect_true(setenv("PRODIGY_NEURON_LISTENER_FD", fd_text, 1) == 0, "listener setenv failed");
  hub = create_hub(sockets[0]);
  expect_true(unsetenv("PRODIGY_NEURON_LISTENER_FD") == 0, "listener unsetenv failed");
  state.reactor = prodigy_io_uring_reactor_create();
  expect_true(state.reactor != NULL, "reactor creation failed");
  expect_true(prodigy_io_uring_reactor_attach_neuron(state.reactor, hub, 0u, &handle) == PRODIGY_RESULT_OK, "attach failed");

  expect_true(prodigy_io_uring_neuron_confirm_pairing_handover(&handle, &zero) == PRODIGY_RESULT_ARGUMENT, "a zero secret was confirmed");
  expect_true(
      prodigy_io_uring_neuron_confirm_pairing_handover(&handle, &retiring) == PRODIGY_RESULT_OK &&
          prodigy_io_uring_neuron_declare_pairing_handover(&handle) == PRODIGY_RESULT_OK,
      "declare failed");
  write_fixture(sockets[1], "frame.pong.capabilities_handover.bin");
  for (round = 0; round < 5; round += 1)
  {
    usleep(20000);
    expect_true(prodigy_io_uring_reactor_once_readable(state.reactor, pipe_fds[0], 5u) == PRODIGY_RESULT_OK, "watch failed");
    expect_true(prodigy_io_uring_reactor_next(state.reactor, &event) == PRODIGY_RESULT_OK, "next while declaring failed");
  }
  expect_fixture(sockets[1], "frame.ping.empty.bin", "the neuron was not asked first");
  expect_fixture(sockets[1], "frame.pairing_handover.declare.bin", "declaration mismatch");
  expect_true(prodigy_io_uring_neuron_confirm_pairing_handover(&handle, &retiring) == PRODIGY_RESULT_OK, "confirm failed");
  for (round = 0; round < 5; round += 1)
  {
    usleep(20000);
    expect_true(prodigy_io_uring_reactor_once_readable(state.reactor, pipe_fds[0], 5u) == PRODIGY_RESULT_OK, "watch failed");
    expect_true(prodigy_io_uring_reactor_next(state.reactor, &event) == PRODIGY_RESULT_OK, "next while confirming failed");
  }
  expect_fixture(sockets[1], "frame.pairing_handover.confirm.bin", "confirmation mismatch");

  expect_true(close(sockets[1]) == 0, "close neuron stream failed");
  sockets[1] = -1;
  for (round = 0; round < 20 && state.reactor->neurons[0]->accepting == 0u; round += 1)
  {
    usleep(20000);
    expect_true(prodigy_io_uring_reactor_once_readable(state.reactor, pipe_fds[0], 5u) == PRODIGY_RESULT_OK, "watch failed");
    expect_true(prodigy_io_uring_reactor_next(state.reactor, &event) == PRODIGY_RESULT_OK, "next while disconnecting failed");
  }
  expect_true(state.reactor->neurons[0]->accepting == 1u, "reactor did not wait on the listener");
  expect_true(
      prodigy_io_uring_neuron_declare_pairing_handover(&handle) == PRODIGY_RESULT_OK &&
          prodigy_io_uring_neuron_confirm_pairing_handover(&handle, &retiring) == PRODIGY_RESULT_OK,
      "handover calls while disconnected failed");

  expect_true(pthread_create(&thread, NULL, run_reactor, &state) == 0, "reactor thread failed");
  neuron = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(neuron >= 0 && connect(neuron, (const struct sockaddr *)&address, sizeof(address)) == 0, "reconnect failed");
  expect_fixture(neuron, "frame.ping.empty.bin", "the restarted neuron was not asked first");
  write_fixture(neuron, "frame.pong.capabilities_handover.bin");
  expect_fixture(neuron, "frame.pairing_handover.declare.bin", "declaration not sent again");
  append_frame(&stream, PRODIGY_CONTAINER_TOPIC_STOP);
  write_all(neuron, stream.data, stream.size);
  prodigy_bytes_free(&stream);
  expect_true(pthread_join(thread, NULL) == 0, "reactor thread join failed");
  expect_true(state.result == PRODIGY_RESULT_OK && state.shutdown_events == 1, "stop not reported");
  usleep(100000);
  expect_true(recv(neuron, &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN, "a confirmation reached another connection");

  prodigy_io_uring_reactor_destroy(state.reactor);
  prodigy_neuron_hub_destroy(hub);
  expect_true(close(neuron) == 0 && close(sockets[0]) == 0 && close(listener) == 0, "close failed");
  expect_true(close(pipe_fds[0]) == 0 && close(pipe_fds[1]) == 0, "pipe close failed");
  expect_true(unlink(address.sun_path) == 0 && rmdir(directory) == 0, "path cleanup failed");
}

typedef struct neuron_reader_state {
  int fd;
  size_t first_payload_size;
  int done;
} neuron_reader_state;

/* Reads the large frame, then the frames of the direct calls. */
static void *read_queued_then_direct(void *argument)
{
  neuron_reader_state *state = (neuron_reader_state *)argument;
  uint8_t header[8];
  uint8_t *body = (uint8_t *)malloc(state->first_payload_size + 16u);
  size_t index = 0;

  expect_true(body != NULL, "body allocation failed");
  read_all(state->fd, header, sizeof(header));
  expect_true((uint16_t)(header[4] | ((uint16_t)header[5] << 8)) == (uint16_t)PRODIGY_CONTAINER_TOPIC_STATISTICS, "queued frame not first");
  read_all(state->fd, body, state->first_payload_size + header[6]);
  for (index = 0; index < state->first_payload_size; index += 1u)
  {
    expect_true(body[index] == 0xa5u, "a direct call wrote into the middle of a queued frame");
  }
  free(body);
  expect_frame(state->fd, PRODIGY_CONTAINER_TOPIC_CREDENTIALS_REFRESH, "direct acknowledgement lost, torn or reordered");
  expect_frame(state->fd, PRODIGY_CONTAINER_TOPIC_STATISTICS, "direct statistics lost, torn or reordered");
  expect_frame(state->fd, PRODIGY_CONTAINER_TOPIC_HEALTHY, "direct ready lost, torn or reordered");
  __atomic_store_n(&state->done, 1, __ATOMIC_RELEASE);
  return NULL;
}

static void turn_reactor(prodigy_io_uring_reactor *reactor, int readable_fd)
{
  prodigy_io_uring_reactor_event event;

  usleep(5000);
  expect_true(prodigy_io_uring_reactor_once_readable(reactor, readable_fd, 5u) == PRODIGY_RESULT_OK, "watch failed");
  expect_true(prodigy_io_uring_reactor_next(reactor, &event) == PRODIGY_RESULT_OK, "next failed");
}

/* The hub's own calls share the stream with the reactor: while one of its
 * frames is only partly written they wait behind it. With nothing queued they
 * write at once, so an application that exits without turning the reactor
 * again loses nothing. */
static void test_direct_calls_wait_behind_queued_frames(void)
{
  prodigy_io_uring_reactor *reactor = NULL;
  prodigy_io_uring_neuron_handle handle;
  prodigy_neuron_hub *hub = NULL;
  prodigy_bytes large;
  neuron_reader_state reader;
  pthread_t thread;
  uint8_t *payload = NULL;
  uint8_t byte = 1u;
  int sockets[2] = {-1, -1};
  int pipe_fds[2] = {-1, -1};
  int small = 4096;
  int round = 0;

  memset(&large, 0, sizeof(large));
  memset(&reader, 0, sizeof(reader));
  expect_true(unsetenv("PRODIGY_NEURON_LISTENER_FD") == 0, "listener unsetenv failed");
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair failed");
  expect_true(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0, "SO_SNDBUF failed");
  expect_true(setsockopt(sockets[1], SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)) == 0, "SO_RCVBUF failed");
  expect_true(pipe(pipe_fds) == 0, "pipe failed");
  write_all(pipe_fds[1], &byte, 1u);
  hub = create_hub(sockets[0]);
  reactor = prodigy_io_uring_reactor_create();
  expect_true(reactor != NULL, "reactor creation failed");
  expect_true(prodigy_io_uring_reactor_attach_neuron(reactor, hub, 0u, &handle) == PRODIGY_RESULT_OK, "attach failed");

  expect_true(prodigy_neuron_hub_publish_statistic(hub, 1u, 2u) == PRODIGY_RESULT_OK, "direct statistic failed");
  expect_true(reactor->neurons[0]->send_head == NULL, "a direct call was queued behind nothing");
  expect_frame(sockets[1], PRODIGY_CONTAINER_TOPIC_STATISTICS, "direct statistic not written at once");

  reader.fd = sockets[1];
  reader.first_payload_size = 1024u * 1024u;
  payload = (uint8_t *)malloc(reader.first_payload_size);
  expect_true(payload != NULL, "payload allocation failed");
  memset(payload, 0xa5, reader.first_payload_size);
  expect_true(prodigy_build_message_frame(PRODIGY_CONTAINER_TOPIC_STATISTICS, payload, reader.first_payload_size, &large) == PRODIGY_RESULT_OK, "large frame failed");
  free(payload);
  expect_true(prodigy_io_uring_queue_send_bytes(reactor, 0u, &large, 0u) == PRODIGY_RESULT_OK, "queue failed");
  for (round = 0; round < 50 && reactor->neurons[0]->send_head->offset == 0u; round += 1)
  {
    turn_reactor(reactor, pipe_fds[0]);
  }
  expect_true(
      reactor->neurons[0]->send_head != NULL && reactor->neurons[0]->send_head->offset != 0u,
      "the queued frame is not partly written");

  expect_true(pthread_create(&thread, NULL, read_queued_then_direct, &reader) == 0, "reader thread failed");
  expect_true(prodigy_neuron_hub_acknowledge_credentials_refresh(hub) == PRODIGY_RESULT_OK, "direct acknowledgement failed");
  expect_true(prodigy_neuron_hub_publish_statistic(hub, 1u, 2u) == PRODIGY_RESULT_OK, "direct statistic failed");
  expect_true(prodigy_neuron_hub_signal_ready(hub) == PRODIGY_RESULT_OK, "direct ready failed");
  for (round = 0; round < 5000 && __atomic_load_n(&reader.done, __ATOMIC_ACQUIRE) == 0; round += 1)
  {
    turn_reactor(reactor, pipe_fds[0]);
  }
  expect_true(pthread_join(thread, NULL) == 0, "reader thread join failed");

  /* Either side may go first: the reactor here, the hub in the next round. */
  prodigy_io_uring_reactor_destroy(reactor);
  expect_true(prodigy_neuron_hub_publish_statistic(hub, 1u, 2u) == PRODIGY_RESULT_OK, "direct statistic without the reactor failed");
  expect_frame(sockets[1], PRODIGY_CONTAINER_TOPIC_STATISTICS, "direct statistic without the reactor lost");
  reactor = prodigy_io_uring_reactor_create();
  expect_true(reactor != NULL, "second reactor creation failed");
  expect_true(prodigy_io_uring_reactor_attach_neuron(reactor, hub, 0u, &handle) == PRODIGY_RESULT_OK, "second attach failed");
  prodigy_neuron_hub_destroy(hub);
  prodigy_io_uring_reactor_destroy(reactor);
  expect_true(close(sockets[0]) == 0 && close(sockets[1]) == 0, "close failed");
  expect_true(close(pipe_fds[0]) == 0 && close(pipe_fds[1]) == 0, "pipe close failed");
}

static void step_reactor(prodigy_io_uring_reactor *reactor, int readable_fd, const char *message)
{
  prodigy_io_uring_reactor_event event;

  usleep(20000);
  expect_true(prodigy_io_uring_reactor_once_readable(reactor, readable_fd, 5u) == PRODIGY_RESULT_OK, "watch failed");
  expect_true(prodigy_io_uring_reactor_next(reactor, &event) == PRODIGY_RESULT_OK, message);
}

/* Cousin progress goes out only once this connection has carried a fleet
 * notice, and never while the reactor waits for a restarted Neuron. */
static void test_cousin_progress(void)
{
  const prodigy_cousin_progress progress = {
      .from_tag = 23u,
      .to_tag = 7u,
      .state = PRODIGY_COUSIN_STREAM_STREAMING,
      .bytes_behind = UINT64_C(0x1112131415161718),
      .oldest_waiting_ms = 1500u};
  prodigy_cousin_progress stray = progress;
  prodigy_cousin_progress invalid = progress;
  reactor_thread_state state;
  prodigy_io_uring_neuron_handle handle;
  prodigy_neuron_hub *hub = NULL;
  prodigy_bytes stream;
  struct sockaddr_un address;
  char directory[] = "/tmp/prodigy-c-reactor-fleet-XXXXXX";
  char fd_text[32];
  pthread_t thread;
  uint8_t byte = 1u;
  int sockets[2] = {-1, -1};
  int pipe_fds[2] = {-1, -1};
  int listener = -1;
  int neuron = -1;
  int round = 0;

  stray.state = PRODIGY_COUSIN_STREAM_WAITING;
  invalid.to_tag = invalid.from_tag;
  memset(&state, 0, sizeof(state));
  memset(&stream, 0, sizeof(stream));
  expect_true(mkdtemp(directory) != NULL, "mkdtemp failed");
  memset(&address, 0, sizeof(address));
  address.sun_family = AF_UNIX;
  snprintf(address.sun_path, sizeof(address.sun_path), "%s/neuron.sock", directory);
  listener = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(listener >= 0 && bind(listener, (const struct sockaddr *)&address, sizeof(address)) == 0 && listen(listener, 4) == 0, "listener failed");
  expect_true(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair failed");
  expect_true(pipe(pipe_fds) == 0, "pipe failed");
  write_all(pipe_fds[1], &byte, 1u);

  snprintf(fd_text, sizeof(fd_text), "%d", listener);
  expect_true(setenv("PRODIGY_NEURON_LISTENER_FD", fd_text, 1) == 0, "listener setenv failed");
  hub = create_hub(sockets[0]);
  expect_true(unsetenv("PRODIGY_NEURON_LISTENER_FD") == 0, "listener unsetenv failed");
  state.reactor = prodigy_io_uring_reactor_create();
  expect_true(state.reactor != NULL, "reactor creation failed");
  expect_true(prodigy_io_uring_reactor_attach_neuron(state.reactor, hub, 0u, &handle) == PRODIGY_RESULT_OK, "attach failed");

  expect_true(
      prodigy_io_uring_neuron_report_cousin_progress(NULL, &progress) == PRODIGY_RESULT_ARGUMENT &&
          prodigy_io_uring_neuron_report_cousin_progress(&handle, &invalid) == PRODIGY_RESULT_ARGUMENT,
      "malformed cousin progress accepted");
  expect_true(prodigy_io_uring_neuron_report_cousin_progress(&handle, &stray) == PRODIGY_RESULT_OK, "early cousin progress failed");
  write_fixture(sockets[1], "frame.fleet_clusters.three.bin");
  for (round = 0; round < 20 && prodigy_neuron_hub_fleet_clusters(hub) == NULL; round += 1)
  {
    step_reactor(state.reactor, pipe_fds[0], "next while reading the fleet notice failed");
  }
  expect_true(prodigy_neuron_hub_fleet_clusters(hub) != NULL, "fleet notice not kept");
  expect_true(prodigy_io_uring_neuron_report_cousin_progress(&handle, &progress) == PRODIGY_RESULT_OK, "cousin progress failed");
  for (round = 0; round < 3; round += 1)
  {
    step_reactor(state.reactor, pipe_fds[0], "next while reporting failed");
  }
  expect_fixture(sockets[1], "frame.cousin_progress.sending.bin", "cousin progress mismatch");

  expect_true(close(sockets[1]) == 0, "close neuron stream failed");
  sockets[1] = -1;
  for (round = 0; round < 20 && state.reactor->neurons[0]->accepting == 0u; round += 1)
  {
    step_reactor(state.reactor, pipe_fds[0], "next while disconnecting failed");
  }
  expect_true(state.reactor->neurons[0]->accepting == 1u, "reactor did not wait on the listener");
  expect_true(
      prodigy_io_uring_neuron_report_cousin_progress(&handle, &stray) == PRODIGY_RESULT_OK &&
          state.reactor->neurons[0]->held_bytes == 0u && prodigy_neuron_hub_fleet_clusters(hub) != NULL,
      "cousin progress held while disconnected");

  neuron = socket(AF_UNIX, SOCK_STREAM, 0);
  expect_true(neuron >= 0 && connect(neuron, (const struct sockaddr *)&address, sizeof(address)) == 0, "reconnect failed");
  for (round = 0; round < 20 && state.reactor->neurons[0]->accepting != 0u; round += 1)
  {
    step_reactor(state.reactor, pipe_fds[0], "next while reconnecting failed");
  }
  expect_true(prodigy_io_uring_neuron_report_cousin_progress(&handle, &stray) == PRODIGY_RESULT_OK, "early cousin progress failed");
  append_frame(&stream, PRODIGY_CONTAINER_TOPIC_PING);
  write_all(neuron, stream.data, stream.size);
  prodigy_bytes_free(&stream);
  append_frame(&stream, PRODIGY_CONTAINER_TOPIC_STOP);
  expect_true(pthread_create(&thread, NULL, run_reactor, &state) == 0, "reactor thread failed");
  expect_fixture(neuron, "frame.ping.empty.bin", "a restarted neuron heard cousin progress first");
  write_all(neuron, stream.data, stream.size);
  prodigy_bytes_free(&stream);
  expect_true(pthread_join(thread, NULL) == 0, "reactor thread join failed");
  expect_true(state.result == PRODIGY_RESULT_OK && state.shutdown_events == 1, "stop not reported");

  prodigy_io_uring_reactor_destroy(state.reactor);
  prodigy_neuron_hub_destroy(hub);
  expect_true(close(neuron) == 0 && close(sockets[0]) == 0 && close(listener) == 0, "close failed");
  expect_true(close(pipe_fds[0]) == 0 && close(pipe_fds[1]) == 0, "pipe close failed");
  expect_true(unlink(address.sun_path) == 0 && rmdir(directory) == 0, "path cleanup failed");
}

int main(void)
{
  test_watch_slots();
  test_mesh_first_pairing();
  test_mesh_retry(MESH_SILENT);
  test_mesh_retry(MESH_CLOSED);
  test_mesh_retry(MESH_WRONG_REPLY);
  test_mesh_retry(MESH_WRONG_ROUND);
  test_mesh_retry(MESH_DIAL_TIMEOUT);
  test_neuron_stream();
  test_disconnected_frames_follow_replay();
  test_lost_stream_without_listener_is_an_error();
  test_held_frames_are_bounded();
  test_signals_while_disconnected_are_not_duplicated();
  test_pairing_handover();
  test_direct_calls_wait_behind_queued_frames();
  test_cousin_progress();
  puts("c io_uring reactor self-test passed");
  return 0;
}
