# kerlico/openvpn — builds standalone (top level) or as a submodule of kerlico/kerlico.
cmake_minimum_required(VERSION 3.21)
project(kerlico-openvpn LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL)
  include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/KerlicoSdk.cmake)
endif()
option(KERLICO_BUILD_TESTS "Build protocol tests" ON)

add_library(kerlico-openvpn STATIC
  src/openvpn.cpp
  src/inbound.cpp
  src/module.cpp)
target_include_directories(kerlico-openvpn PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(kerlico-openvpn PUBLIC kerlico-module kerlico-ipstack PRIVATE kerlico-ssl kerlico-crypto)
kerlico_add_protocol(NAME openvpn TARGET kerlico-openvpn)

if(PROJECT_IS_TOP_LEVEL)
  # Single-protocol server: same config format as kerlico-server.
  kerlico_add_module_registry()
  kerlico_add_server_executable(kerlico-openvpn-server)
endif()

if(KERLICO_BUILD_TESTS)
  kerlico_add_test(openvpn SOURCES tests/openvpn.cpp LIBS kerlico-openvpn kerlico-ssl kerlico-crypto)
  kerlico_add_test(openvpn_inbound SOURCES tests/inbound.cpp LIBS kerlico-openvpn kerlico-ssl kerlico-crypto)
endif()
