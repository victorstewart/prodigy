if (NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

file(READ "${PRODIGY_ROOT}/switchboard/common/structs.h" COMMON)
file(READ "${PRODIGY_ROOT}/switchboard/kernel/host.ingress.router.ebpf.c" HOST_INGRESS)

foreach(REQUIRED IN ITEMS
   "switchboardHostIngressOverlayMinimumLinearBytes(__be16 wire_protocol, __u8 inner_protocol, __u8 transport_protocol)"
   "switchboardPacketBudgetTransportHeaderBytes(transport_protocol)")
   string(FIND "${COMMON}" "${REQUIRED}" OFFSET)
   if (OFFSET EQUAL -1)
      message(FATAL_ERROR "host-ingress overlay sizing contract is missing: ${REQUIRED}")
   endif()
endforeach()

foreach(REQUIRED IN ITEMS
   "overlay_inner_ipv4_matches_declared_endpoint"
   "overlay_inner_ipv6_matches_declared_endpoint"
   "whitehole_binding_lookup(portal.proto, false, &portal.addr4, portal.port, &binding)"
   "whitehole_binding_lookup(portal.proto, true, portal.addr6, portal.port, &binding)"
   "inner_protocol != IPPROTO_IPIP && inner_protocol != IPPROTO_IPV6"
   "overlay_minimum_linear_bytes(skb, eth->h_proto, &minimum_linear_bytes)"
   "bpf_skb_pull_data(skb, minimum_linear_bytes)"
   "if (routing_bytes > *minimum_bytes) *minimum_bytes = routing_bytes")
   string(FIND "${HOST_INGRESS}" "${REQUIRED}" OFFSET)
   if (OFFSET EQUAL -1)
      message(FATAL_ERROR "host-ingress overlay dispatch contract is missing: ${REQUIRED}")
   endif()
endforeach()

foreach(FORBIDDEN IN ITEMS
   "overlay_inner_ipv4_matches_external_portal"
   "overlay_inner_ipv6_matches_external_portal"
   "switchboardHostIngressOverlayMinimumLinearBytes(eth->h_proto)")
   string(FIND "${HOST_INGRESS}" "${FORBIDDEN}" OFFSET)
   if (NOT OFFSET EQUAL -1)
      message(FATAL_ERROR "host-ingress overlay retains incomplete dispatch: ${FORBIDDEN}")
   endif()
endforeach()

string(FIND "${HOST_INGRESS}" "bool decapped =" DECAP_OFFSET)
if (DECAP_OFFSET EQUAL -1)
   message(FATAL_ERROR "host-ingress overlay decapsulation is missing")
endif()
string(SUBSTRING "${HOST_INGRESS}" ${DECAP_OFFSET} -1 POST_DECAP)
string(FIND "${POST_DECAP}" "bool handledDecappedIPv6Portal" IPV6_PORTAL_OFFSET)
string(FIND "${POST_DECAP}" "if (localSubnetContainsDaddr(daddr6))" IPV6_ROUTE_OFFSET)
if (IPV6_PORTAL_OFFSET EQUAL -1 OR
    IPV6_ROUTE_OFFSET LESS IPV6_PORTAL_OFFSET)
   message(FATAL_ERROR "decapped IPv6 portals must be dispatched before private IPv6 routing")
endif()

# The Mothership management endpoint is the one host-stack destination the
# overlay decapsulates: TCP to an exact (address, port) the master's Neuron
# lists in a four-entry map, and a Packet Too Big that quotes a TCP segment
# sent from that same endpoint. Every other public destination, and every
# other control message, stays refused.
file(READ "${PRODIGY_ROOT}/switchboard/kernel/overlay.ingress.auth.h" INGRESS_AUTH)
foreach(REQUIRED IN ITEMS
   "__type(key, struct switchboard_host_management6_key);\n  __type(value, __u8);\n  __uint(max_entries, 4);\n} host_mgmt6 SEC(\".maps\");")
   string(FIND "${INGRESS_AUTH}" "${REQUIRED}" OFFSET)
   if (OFFSET EQUAL -1)
      message(FATAL_ERROR "host-ingress management endpoint map contract is missing: ${REQUIRED}")
   endif()
endforeach()
foreach(REQUIRED IN ITEMS
   "  if (portal.proto == IPPROTO_TCP && hostManagementEndpointIPv6(inner6->daddr.s6_addr, l4.dest))"
   "  if (ipv6 && portal.proto == IPPROTO_TCP && hostManagementEndpointIPv6(portal.addr6, portal.port))")
   string(FIND "${HOST_INGRESS}" "${REQUIRED}" OFFSET)
   if (OFFSET EQUAL -1)
      message(FATAL_ERROR "host-ingress management endpoint admission is missing or no longer TCP-only IPv6: ${REQUIRED}")
   endif()
endforeach()
string(REGEX MATCHALL "hostManagementEndpointIPv6\\(" MGMT_USES "${HOST_INGRESS}")
list(LENGTH MGMT_USES MGMT_USE_COUNT)
if (NOT MGMT_USE_COUNT EQUAL 2)
   message(FATAL_ERROR "host-ingress management endpoint must be admitted only as TCP and as the source of a quoted TCP segment, not ${MGMT_USE_COUNT} ways")
endif()
# The quote's source is the endpoint only because the parser proves it is a
# Packet Too Big, addressed to the sender it quotes.
file(READ "${PRODIGY_ROOT}/switchboard/kernel/packet.too.big.ingress.h" PTB_INGRESS)
foreach(REQUIRED IN ITEMS
   "icmp->type != ICMPV6_PKT_TOOBIG || icmp->code != 0"
   "bpf_memcmp(outer->daddr.s6_addr, quote->saddr.s6_addr, 16) != 0")
   string(FIND "${PTB_INGRESS}" "${REQUIRED}" OFFSET)
   if (OFFSET EQUAL -1)
      message(FATAL_ERROR "Packet Too Big quote contract is missing: ${REQUIRED}")
   endif()
endforeach()
string(FIND "${COMMON}" "struct switchboard_host_management6_key {\n  __u8 address[16];\n  __be16 port;\n  __u8 pad[2];\n};" MGMT_KEY_OFFSET)
if (MGMT_KEY_OFFSET EQUAL -1)
   message(FATAL_ERROR "host-ingress management endpoint key layout changed")
endif()
