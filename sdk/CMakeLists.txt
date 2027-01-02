# Kerlico SDK: the shared framework every protocol builds against and the
# server assembly. Added by the main repository and, standalone, by each
# protocol repository (see cmake/Kerlico.cmake and docs/architecture.md §5).
#
#   kerlico-core      domain types, socket tuning, containers, parallel crypto
#   kerlico-dns       standalone DNS resolver / listener / FakeDNS
#   kerlico-outbound  the only dialer: rules, exits, landings, stats
#   kerlico-ipstack   user-space IPv4/IPv6 TCP/UDP stack
#   kerlico-lshpack   HPACK for HTTP/2
#   kerlico-blake3    BLAKE3 hash and key derivation
#   kerlico-module    ProtocolModule contract + JSON helpers
#   kerlico-bgp       protocol-agnostic MP-BGP speaker, LPM FIB, TUN, route sync
#   kerlico-server    config, gRPC API, Server (protocol-agnostic)
cmake_minimum_required(VERSION 3.22)

include(${CMAKE_CURRENT_LIST_DIR}/cmake/BuildBoringSSL.cmake)
include(${CMAKE_CURRENT_LIST_DIR}/cmake/Kerlico.cmake)
kerlico_build_boringssl()

option(KERLICO_SDK_TESTS "Build the SDK unit tests" OFF)

set(SDK ${CMAKE_CURRENT_SOURCE_DIR})
set(K ${SDK}/kerlico)

add_library(kerlico-core STATIC ${K}/core/domain.cpp ${K}/core/listener.cpp)
target_include_directories(kerlico-core PUBLIC ${SDK})

add_library(kerlico-json INTERFACE)
target_include_directories(kerlico-json INTERFACE ${SDK}/third_party)

add_library(kerlico-dns STATIC
  ${K}/dns/dns.cpp
  ${K}/dns/io.cpp
  ${K}/dns/listener.cpp
  ${K}/dns/wire.cpp)
target_link_libraries(kerlico-dns PUBLIC kerlico-core kerlico-json)

add_library(kerlico-outbound STATIC
  ${K}/outbound/outbound.cpp
  ${K}/outbound/destination.cpp
  ${K}/outbound/routing.cpp
  ${K}/outbound/sniff.cpp
  ${K}/outbound/stats.cpp
  ${K}/outbound/p2p_assist.cpp
  ${K}/outbound/p2p_wire.cpp
  ${K}/outbound/p2p_server.cpp
  ${K}/outbound/p2p_coordinator.cpp)
target_link_libraries(kerlico-outbound PUBLIC kerlico-core kerlico-dns PRIVATE kerlico-crypto)

add_library(kerlico-ipstack STATIC
  ${K}/ip_stack/ip_stack.cpp
  ${K}/ip_stack/address.cpp
  ${K}/ip_stack/packet.cpp
  ${K}/ip_stack/packet.hpp
  ${K}/ip_stack/stack_core.hpp
  ${K}/ip_stack/tcp.cpp
  ${K}/ip_stack/tcp.hpp
  ${K}/ip_stack/tcp_receive.cpp
  ${K}/ip_stack/udp.cpp
  ${K}/ip_stack/udp.hpp)
target_include_directories(kerlico-ipstack PUBLIC ${K}/ip_stack)
target_link_libraries(kerlico-ipstack PUBLIC kerlico-outbound PRIVATE kerlico-crypto)

add_subdirectory(${SDK}/third_party/blake3)

include(CheckIncludeFiles)
check_include_files("sys/queue.h" KERLICO_HAVE_SYS_QUEUE_H)
add_library(kerlico-lshpack STATIC
  ${SDK}/third_party/lshpack/lshpack.c
  ${SDK}/third_party/lshpack/deps/xxhash/xxhash.c)
target_include_directories(kerlico-lshpack
  PUBLIC ${SDK}/third_party/lshpack
  PRIVATE ${SDK}/third_party/lshpack/deps/xxhash)
if(NOT KERLICO_HAVE_SYS_QUEUE_H)
  target_include_directories(kerlico-lshpack PUBLIC ${SDK}/third_party/lshpack/compat/queue)
endif()
target_compile_definitions(kerlico-lshpack PRIVATE XXH_HEADER_NAME="xxhash.h")
target_compile_options(kerlico-lshpack PRIVATE -w)

add_library(kerlico-module STATIC ${K}/module/module.cpp)
target_link_libraries(kerlico-module PUBLIC kerlico-outbound kerlico-json)

add_library(kerlico-bgp STATIC
  ${K}/bgp/fib.cpp
  ${K}/bgp/tun.cpp
  ${K}/bgp/route_sync.cpp
  ${K}/bgp/router_config.cpp
  ${K}/bgp/wire.cpp
  ${K}/bgp/policy.cpp
  ${K}/bgp/rib.cpp
  ${K}/bgp/transit_pep.cpp
  ${K}/bgp/overlay.cpp
  ${K}/bgp/bgp.cpp)
target_link_libraries(kerlico-bgp PUBLIC kerlico-module kerlico-ipstack PRIVATE kerlico-crypto)

add_library(kerlico-server STATIC
  ${K}/server/config.cpp
  ${K}/server/config/address.cpp
  ${K}/server/config/proxy.cpp
  ${K}/server/config/links.cpp
  ${K}/server/config/bgp.cpp
  ${K}/server/config/forwards.cpp
  ${K}/server/port_forward.cpp
  ${K}/server/forward/reactor.cpp
  ${K}/server/forward/targets.cpp
  ${K}/server/forward/udp.cpp
  ${K}/server/forward/workers.cpp
  ${K}/server/api.cpp
  ${K}/server/api/client.cpp
  ${K}/server/api/connection.cpp
  ${K}/server/api/http2.cpp
  ${K}/server/api/rpc.cpp
  ${K}/server/keygen.cpp
  ${K}/server/server.cpp
  ${K}/server/server_default.cpp)
target_link_libraries(kerlico-server PUBLIC kerlico-module kerlico-bgp PRIVATE kerlico-lshpack kerlico-crypto)

if(KERLICO_SDK_TESTS)
  kerlico_add_test(core SOURCES ${K}/core/tests/domain.cpp LIBS kerlico-core)
  kerlico_add_test(listener SOURCES ${K}/core/tests/listener.cpp LIBS kerlico-core)
  set_tests_properties(listener PROPERTIES TIMEOUT 15)
  kerlico_add_test(dns SOURCES ${K}/dns/tests/dns.cpp LIBS kerlico-dns)
  kerlico_add_test(ip_stack SOURCES ${K}/ip_stack/tests/packet.cpp LIBS kerlico-ipstack)
  foreach(t stats landing_failover default_exit udp_receive link_dial)
    kerlico_add_test(outbound_${t} SOURCES ${K}/outbound/tests/${t}.cpp LIBS kerlico-outbound)
  endforeach()
  set_tests_properties(outbound_udp_receive PROPERTIES TIMEOUT 15)
  kerlico_add_test(bgp_and_fib SOURCES ${K}/bgp/tests/bgp_and_fib_test.cpp LIBS kerlico-bgp)
  set_tests_properties(outbound_link_dial bgp_and_fib PROPERTIES TIMEOUT 60)
  kerlico_add_test(lshpack_hash SOURCES ${K}/server/tests/lshpack_hash.cpp LIBS kerlico-lshpack)
  kerlico_add_test(module_check SOURCES ${K}/server/tests/module_check.cpp LIBS kerlico-server)
  kerlico_add_test(config SOURCES ${K}/server/tests/config.cpp LIBS kerlico-server)
  kerlico_add_test(link_config SOURCES ${K}/server/tests/link_config.cpp LIBS kerlico-server)
  kerlico_add_test(server_runtime SOURCES ${K}/server/tests/server_runtime.cpp LIBS kerlico-server kerlico-lshpack)
  set_tests_properties(link_config server_runtime PROPERTIES TIMEOUT 30)
endif()
