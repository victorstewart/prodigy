// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <unistd.h>

#include <ebpf/program.h>
#include <networking/netlink.h>

// The container's host-side ct_link_ingress hook is a TCX link. A link lives
// only as long as a reference to it, and a Neuron that execs into its
// successor (or restarts) closes every descriptor it held. Without a bpffs
// pin the hook vanished with the old process, and the container's direct
// overlay egress (its replies to a remote ingress among them) was dropped
// until the successor restored the container and the master resent the
// overlay routes. The pin keeps the exact link, its program and maps in
// service; the successor adopts it as a preattached program.
static inline void switchboardContainerLinkIngressPinPath(String& path, uint32_t ifindex)
{
  path.snprintf<"/sys/fs/bpf/prodigy_container_link_ingress_{itoa}"_ctv>(ifindex);
}

// Attach and retain. Interface indexes are reused, so a pin left for a
// destroyed device (whose link is already defunct) is replaced. A hook that
// cannot be retained is detached: the caller fails closed.
static inline BPFProgram *switchboardAttachRetainedContainerLinkIngress(NetDevice& host, String& objectPath)
{
  if (host.ifidx == 0) return nullptr;
  BPFProgram *program = host.attachBPF(BPF_TCX_INGRESS, objectPath, "ct_link_ingress"_ctv);
  if (program == nullptr) return nullptr;
  String path = {};
  switchboardContainerLinkIngressPinPath(path, host.ifidx);
  struct bpf_prog_info info = {};
  __u32 length = sizeof(info);
  BPFProgram::TCXIdentity link = {};
  bool pinned = (::unlink(path.c_str()) == 0 || errno == ENOENT) &&
      bpf_prog_get_info_by_fd(program->prog_fd, &info, &length) == 0 &&
      BPFProgram::openTCXIdentity(int(host.ifidx), BPF_TCX_INGRESS, info.id, link);
  pinned = pinned && bpf_obj_pin(link.linkFD, path.c_str()) == 0;
  BPFProgram::closeTCXIdentity(link);
  if (!pinned)
  {
    host.detachBPF(BPF_TCX_INGRESS);
    return nullptr;
  }
  return program;
}

// Releasing the pin before the owner's own reference is closed makes an
// explicit teardown detach the hook; an adopted program holds no link
// reference, so the pin is its last one.
static inline void switchboardReleaseContainerLinkIngress(uint32_t ifindex)
{
  if (ifindex == 0) return;
  String path = {};
  switchboardContainerLinkIngressPinPath(path, ifindex);
  (void)::unlink(path.c_str());
}
