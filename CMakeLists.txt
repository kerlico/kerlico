# Kerlico main repository: the SDK, the server assembly and one git submodule
# per protocol under protocols/. Builds the full `kerlico-server`.
# See docs/architecture.md §5.
cmake_minimum_required(VERSION 3.22)
include(sdk/cmake/KerlicoVersion.cmake)
project(kerlico VERSION ${KERLICO_SDK_VERSION} LANGUAGES C CXX)
if(DEFINED KERLICO_SERVER_VERSION)
  message(FATAL_ERROR "KERLICO_SERVER_VERSION applies only to standalone protocol builds")
endif()

include(sdk/cmake/KerlicoDefaults.cmake)
option(KERLICO_BUILD_TESTS "Build Kerlico tests" ON)
set(KERLICO_SDK_TESTS ${KERLICO_BUILD_TESTS} CACHE BOOL "" FORCE)
add_subdirectory(sdk)

# Protocol modules, in registry order. Each entry is a submodule that also
# builds standalone; turn one off with -DKERLICO_WITH_<NAME>=OFF.
set(KERLICO_PROTOCOLS socks shadowsocks anytls mieru hysteria2 vless wireguard openvpn nitrogen)
foreach(p IN LISTS KERLICO_PROTOCOLS)
  string(TOUPPER "${p}" P)
  option(KERLICO_WITH_${P} "Build the ${p} protocol module" ON)
  if(KERLICO_WITH_${P})
    if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/protocols/${p}/CMakeLists.txt")
      message(FATAL_ERROR "protocols/${p} is empty: run `git submodule update --init`")
    endif()
    add_subdirectory(protocols/${p})
  endif()
endforeach()

kerlico_add_module_registry()
kerlico_add_server_executable(kerlico-server-bin OUTPUT_NAME kerlico-server)

option(KERLICO_BUILD_MODULE_SERVERS "Also link an executable per enabled protocol" OFF)
if(KERLICO_BUILD_MODULE_SERVERS)
  kerlico_add_module_servers()
  if(KERLICO_BUILD_TESTS)
    foreach(p IN LISTS KERLICO_PROTOCOLS)
      if(TARGET kerlico-${p}-server)
        add_test(NAME ${p}_example COMMAND kerlico-${p}-server
          -t -c "${CMAKE_CURRENT_SOURCE_DIR}/protocols/${p}/examples/config.json")
      endif()
    endforeach()
  endif()
endif()

# Integration tests over the assembled server.
if(KERLICO_BUILD_TESTS)
  if(KERLICO_WITH_SOCKS AND KERLICO_WITH_SHADOWSOCKS)
    kerlico_add_test(server SOURCES tests/server.cpp LIBS kerlico-server kerlico-modules)
  endif()
  if(KERLICO_WITH_SOCKS)
    kerlico_add_test(api SOURCES tests/api.cpp LIBS kerlico-server kerlico-modules kerlico-lshpack)
  endif()
  if(KERLICO_WITH_NITROGEN AND KERLICO_WITH_VLESS)
    kerlico_add_test(bgp_nitrogen_mesh
      SOURCES tests/bgp_nitrogen_mesh.cpp
      LIBS kerlico-server kerlico-modules)
    set_tests_properties(bgp_nitrogen_mesh PROPERTIES TIMEOUT 60)
  endif()
endif()
