# kerlico/wireguard — builds standalone (top level) or as a submodule of kerlico/kerlico.
cmake_minimum_required(VERSION 3.21)
project(kerlico-wireguard LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL)
  include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/KerlicoSdk.cmake)
endif()
option(KERLICO_BUILD_TESTS "Build protocol tests" ON)

add_library(kerlico-wireguard STATIC
  src/wg.cpp
  src/inbound.cpp
  src/landing.cpp
  src/module.cpp)
target_include_directories(kerlico-wireguard PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(kerlico-wireguard PUBLIC kerlico-module kerlico-ipstack PRIVATE kerlico-crypto)
kerlico_add_protocol(NAME wireguard TARGET kerlico-wireguard)

if(PROJECT_IS_TOP_LEVEL)
  # Single-protocol server: same config format as kerlico-server.
  kerlico_add_module_registry()
  kerlico_add_server_executable(kerlico-wireguard-server)
endif()

if(KERLICO_BUILD_TESTS)
  kerlico_add_test(wg SOURCES tests/wg.cpp LIBS kerlico-wireguard kerlico-crypto)
  kerlico_add_test(wg_inbound SOURCES tests/inbound.cpp LIBS kerlico-wireguard kerlico-crypto)
endif()
