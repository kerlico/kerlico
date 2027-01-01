# Builds the vendored BoringSSL once per build tree and exposes the static
# libraries as imported targets `kerlico-crypto` and `kerlico-ssl`. Both carry
# the BoringSSL include directory, so consumers never add it by hand.
set(KERLICO_BORINGSSL_SRC "${CMAKE_CURRENT_LIST_DIR}/../third_party/boringssl")

function(kerlico_build_boringssl)
    if(TARGET kerlico-crypto)
        return()
    endif()
    set(src "${KERLICO_BORINGSSL_SRC}")
    set(out "${CMAKE_BINARY_DIR}/third_party/boringssl")
    if(NOT EXISTS "${out}/libcrypto.a" OR NOT EXISTS "${out}/libssl.a")
        file(MAKE_DIRECTORY "${out}")
        set(args -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF
                 -DBORINGSSL_ALLOW_CXX_RUNTIME=ON)
        if(CMAKE_TOOLCHAIN_FILE)
            set(_toolchain "${CMAKE_TOOLCHAIN_FILE}")
            if(NOT IS_ABSOLUTE "${_toolchain}")
                if(EXISTS "${CMAKE_BINARY_DIR}/${_toolchain}")
                    set(_toolchain "${CMAKE_BINARY_DIR}/${_toolchain}")
                elseif(EXISTS "${CMAKE_SOURCE_DIR}/${_toolchain}")
                    set(_toolchain "${CMAKE_SOURCE_DIR}/${_toolchain}")
                endif()
            endif()
            list(APPEND args "-DCMAKE_TOOLCHAIN_FILE=${_toolchain}")
        endif()
        execute_process(COMMAND ${CMAKE_COMMAND} "${src}" ${args}
                        WORKING_DIRECTORY "${out}" RESULT_VARIABLE configured)
        if(NOT configured EQUAL 0)
            message(FATAL_ERROR "BoringSSL configure failed")
        endif()
        execute_process(COMMAND ${CMAKE_COMMAND} --build "${out}" -j8 RESULT_VARIABLE built)
        if(NOT built EQUAL 0)
            message(FATAL_ERROR "BoringSSL build failed")
        endif()
    endif()
    add_library(kerlico-crypto STATIC IMPORTED GLOBAL)
    set_target_properties(kerlico-crypto PROPERTIES
        IMPORTED_LOCATION "${out}/libcrypto.a"
        INTERFACE_INCLUDE_DIRECTORIES "${src}/include")
    add_library(kerlico-ssl STATIC IMPORTED GLOBAL)
    set_target_properties(kerlico-ssl PROPERTIES
        IMPORTED_LOCATION "${out}/libssl.a"
        INTERFACE_INCLUDE_DIRECTORIES "${src}/include"
        INTERFACE_LINK_LIBRARIES "kerlico-crypto")
    set(KERLICO_BORINGSSL_OUT "${out}" CACHE INTERNAL "BoringSSL build directory")
endfunction()
