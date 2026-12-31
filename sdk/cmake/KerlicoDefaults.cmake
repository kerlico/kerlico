# Compiler defaults for every Kerlico build. Include this at the top level
# before adding the SDK or any protocol, so all targets share them.
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug)
endif()
add_compile_options(-Wall -Wextra -Wno-unused-parameter)
# Tests are assert-based; keep asserts in every build type.
foreach(_kerlico_flag_var
    CMAKE_CXX_FLAGS_RELEASE
    CMAKE_C_FLAGS_RELEASE
    CMAKE_CXX_FLAGS_RELWITHDEBINFO
    CMAKE_C_FLAGS_RELWITHDEBINFO
    CMAKE_CXX_FLAGS_MINSIZEREL
    CMAKE_C_FLAGS_MINSIZEREL)
    string(REPLACE "-DNDEBUG" "" ${_kerlico_flag_var} "${${_kerlico_flag_var}}")
endforeach()
unset(_kerlico_flag_var)
enable_testing()
