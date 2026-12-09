#pragma once

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// A container or task that fails before exec names the step that failed and
// its errno. The cloned child sends that over a SOCK_SEQPACKET channel the
// Neuron created before clone3 (one packet, written just before _exit); a
// parent-side step formats the same reason directly. The Neuron validates
// the packet before it builds the reason Brain receives.
//
// Reason: "startup failed before exec: <step> <detail> (errno <n> <NAME>)",
// at most prodigyContainerStartupFailureReasonMaxBytes bytes. That is the
// existing bound on the container failure report Brain stores.

enum class ContainerStartupStep : uint8_t {
  none = 0,
  mkdir,
  mount,
  cgroup,
  namespaces,
  idmap,
  rootfs,
  artifactReceive,
  setns,
  exec,
  clone,
  descriptors,
  identity,
  startupSync,
  hostname,
  sysctl,
  securityPolicy,
  chdir,
  environment,
  parameters,
  network,
  storage,
  admission,
  output,
  count
};

static inline const char *containerStartupStepName(ContainerStartupStep step)
{
  switch (step)
  {
    case ContainerStartupStep::mkdir: return "mkdir";
    case ContainerStartupStep::mount: return "mount";
    case ContainerStartupStep::cgroup: return "cgroup";
    case ContainerStartupStep::namespaces: return "namespace";
    case ContainerStartupStep::idmap: return "idmap";
    case ContainerStartupStep::rootfs: return "rootfs";
    case ContainerStartupStep::artifactReceive: return "artifact receive";
    case ContainerStartupStep::setns: return "setns";
    case ContainerStartupStep::exec: return "exec";
    case ContainerStartupStep::clone: return "clone";
    case ContainerStartupStep::descriptors: return "fd";
    case ContainerStartupStep::identity: return "identity";
    case ContainerStartupStep::startupSync: return "startup sync";
    case ContainerStartupStep::hostname: return "hostname";
    case ContainerStartupStep::sysctl: return "sysctl";
    case ContainerStartupStep::securityPolicy: return "security policy";
    case ContainerStartupStep::chdir: return "chdir";
    case ContainerStartupStep::environment: return "environment";
    case ContainerStartupStep::parameters: return "parameters";
    case ContainerStartupStep::network: return "network";
    case ContainerStartupStep::storage: return "storage";
    case ContainerStartupStep::admission: return "admission";
    case ContainerStartupStep::output: return "output";
    case ContainerStartupStep::none:
    case ContainerStartupStep::count:
      break;
  }
  return nullptr;
}

constexpr static uint32_t prodigyContainerStartupFailureMagic = 0x31465350u; // "PSF1"
constexpr static uint16_t prodigyContainerStartupFailureTextMaxBytes = 176;
constexpr static uint64_t prodigyContainerStartupFailureReasonMaxBytes = 256;
constexpr static int32_t prodigyContainerStartupFailureErrnoMax = 4095;

struct ContainerStartupFailureFrameHeader {
  uint32_t magic;
  uint8_t step;
  uint8_t reserved;
  uint16_t textBytes;
  int32_t error;
};
static_assert(sizeof(ContainerStartupFailureFrameHeader) == 12);

constexpr static uint64_t prodigyContainerStartupFailureFrameMaxBytes =
    sizeof(ContainerStartupFailureFrameHeader) + prodigyContainerStartupFailureTextMaxBytes;

struct ContainerStartupFailure {
  ContainerStartupStep step = ContainerStartupStep::none;
  int32_t error = 0;
  char text[prodigyContainerStartupFailureTextMaxBytes + 1] = {};
  uint16_t textBytes = 0;
};

static inline bool containerStartupFailureTextByteValid(uint8_t byte)
{
  return byte >= 0x20 && byte <= 0x7e;
}

// Encodes one frame. Text bytes outside printable ASCII become '.', and text
// beyond the bound is cut. Returns the frame size.
static inline uint64_t containerStartupFailureEncode(uint8_t *frame,
                                                     ContainerStartupStep step,
                                                     int error,
                                                     const char *text,
                                                     uint64_t textBytes)
{
  if (text == nullptr) textBytes = 0;
  if (textBytes > prodigyContainerStartupFailureTextMaxBytes) textBytes = prodigyContainerStartupFailureTextMaxBytes;
  if (error < 0 || error > prodigyContainerStartupFailureErrnoMax) error = 0;
  ContainerStartupFailureFrameHeader header = {};
  header.magic = prodigyContainerStartupFailureMagic;
  header.step = uint8_t(step);
  header.textBytes = uint16_t(textBytes);
  header.error = int32_t(error);
  memcpy(frame, &header, sizeof(header));
  for (uint64_t index = 0; index < textBytes; ++index)
  {
    const uint8_t byte = uint8_t(text[index]);
    frame[sizeof(header) + index] = containerStartupFailureTextByteValid(byte) ? byte : uint8_t('.');
  }
  return sizeof(header) + textBytes;
}

// The receiver's ingress check: exact size, magic, a known step, a bounded
// errno and printable bounded text. Anything else is refused whole.
static inline bool containerStartupFailureDecode(const uint8_t *frame, uint64_t size, ContainerStartupFailure& failure)
{
  failure = {};
  if (frame == nullptr || size < sizeof(ContainerStartupFailureFrameHeader) ||
      size > prodigyContainerStartupFailureFrameMaxBytes)
  {
    return false;
  }
  ContainerStartupFailureFrameHeader header = {};
  memcpy(&header, frame, sizeof(header));
  if (header.magic != prodigyContainerStartupFailureMagic || header.reserved != 0 ||
      header.step == uint8_t(ContainerStartupStep::none) || header.step >= uint8_t(ContainerStartupStep::count) ||
      header.error < 0 || header.error > prodigyContainerStartupFailureErrnoMax ||
      header.textBytes > prodigyContainerStartupFailureTextMaxBytes ||
      size != sizeof(header) + uint64_t(header.textBytes))
  {
    return false;
  }
  for (uint16_t index = 0; index < header.textBytes; ++index)
  {
    if (containerStartupFailureTextByteValid(frame[sizeof(header) + index]) == false)
    {
      return false;
    }
  }
  failure.step = ContainerStartupStep(header.step);
  failure.error = header.error;
  failure.textBytes = header.textBytes;
  memcpy(failure.text, frame + sizeof(header), header.textBytes);
  failure.text[header.textBytes] = '\0';
  return true;
}

// Cloned child: send the frame, never block, never fail the caller.
static inline void containerStartupFailureSend(int fd, ContainerStartupStep step, int error, const char *text, uint64_t textBytes)
{
  if (fd < 0) return;
  uint8_t frame[prodigyContainerStartupFailureFrameMaxBytes];
  const uint64_t frameBytes = containerStartupFailureEncode(frame, step, error, text, textBytes);
  (void)send(fd, frame, frameBytes, MSG_DONTWAIT | MSG_NOSIGNAL);
}

enum class ContainerStartupFailureReceive : uint8_t { none, received, invalid };

// Neuron: read the one frame the exited child left, without blocking.
static inline ContainerStartupFailureReceive containerStartupFailureReceive(int fd, ContainerStartupFailure& failure)
{
  failure = {};
  if (fd < 0) return ContainerStartupFailureReceive::none;
  uint8_t frame[prodigyContainerStartupFailureFrameMaxBytes + 1];
  const ssize_t received = recv(fd, frame, sizeof(frame), MSG_DONTWAIT | MSG_TRUNC);
  if (received <= 0) return ContainerStartupFailureReceive::none;
  if (uint64_t(received) > prodigyContainerStartupFailureFrameMaxBytes ||
      containerStartupFailureDecode(frame, uint64_t(received), failure) == false)
  {
    failure = {};
    return ContainerStartupFailureReceive::invalid;
  }
  return ContainerStartupFailureReceive::received;
}

static inline const char *containerStartupErrnoName(int error)
{
  const char *name = (error > 0) ? strerrorname_np(error) : nullptr;
  return name != nullptr ? name : "E?";
}

// Formats the reason into `out` (NUL-terminated); returns its length, at most
// prodigyContainerStartupFailureReasonMaxBytes. The detail is cut first so the
// step and errno always survive.
static inline uint64_t containerStartupFailureFormat(char *out,
                                                     uint64_t capacity,
                                                     ContainerStartupStep step,
                                                     int error,
                                                     const char *detail,
                                                     uint64_t detailBytes,
                                                     uint64_t maxBytes = prodigyContainerStartupFailureReasonMaxBytes)
{
  if (out == nullptr || capacity == 0) return 0;
  const char *stepName = containerStartupStepName(step);
  if (stepName == nullptr) stepName = "unknown step";
  char suffix[64];
  int suffixBytes = 0;
  if (error > 0)
  {
    suffixBytes = snprintf(suffix, sizeof(suffix), " (errno %d %s)", error, containerStartupErrnoName(error));
  }
  else
  {
    suffixBytes = snprintf(suffix, sizeof(suffix), " (errno 0)");
  }
  if (suffixBytes < 0) suffixBytes = 0;
  char prefix[64];
  int prefixBytes = snprintf(prefix, sizeof(prefix), "startup failed before exec: %s", stepName);
  if (prefixBytes < 0) prefixBytes = 0;

  uint64_t limit = maxBytes;
  if (limit > capacity - 1) limit = capacity - 1;
  uint64_t fixed = uint64_t(prefixBytes) + uint64_t(suffixBytes);
  if (detail == nullptr) detailBytes = 0;
  uint64_t detailBudget = (limit > fixed + 1) ? (limit - fixed - 1) : 0;
  if (detailBytes > detailBudget) detailBytes = detailBudget;

  uint64_t length = 0;
  auto append = [&](const char *bytes, uint64_t count) {
    for (uint64_t index = 0; index < count && length < limit; ++index)
    {
      const uint8_t byte = uint8_t(bytes[index]);
      out[length++] = containerStartupFailureTextByteValid(byte) ? char(byte) : '.';
    }
  };
  append(prefix, uint64_t(prefixBytes));
  if (detailBytes > 0)
  {
    append(" ", 1);
    append(detail, detailBytes);
  }
  append(suffix, uint64_t(suffixBytes));
  out[length] = '\0';
  return length;
}

static inline uint64_t containerStartupFailureFormat(char *out, uint64_t capacity, const ContainerStartupFailure& failure)
{
  return containerStartupFailureFormat(out, capacity, failure.step, failure.error, failure.text, failure.textBytes);
}
