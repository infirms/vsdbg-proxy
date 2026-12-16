cmake_minimum_required(VERSION 3.25)

project(vsdbg_proxy LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
    message(FATAL_ERROR "vsdbg-proxy currently supports Windows only")
endif()

add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE
    _WIN32_WINNT=0x0A00 WINVER=0x0A00)

function(vsdbg_proxy_common_options target)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    target_include_directories(${target} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party"
    )
    target_link_options(${target} PRIVATE -static)
endfunction()

add_executable(vsdbg-proxy
    src/main.cc
    src/dap.cc
    src/handshake.cc
    src/sha256.cc
    src/platform_win32.cc
)
vsdbg_proxy_common_options(vsdbg-proxy)
target_link_options(vsdbg-proxy PRIVATE -municode)

install(TARGETS vsdbg-proxy RUNTIME DESTINATION .)

enable_testing()

add_executable(vsdbg-proxy-tests
    tests/handshake_test.cc
    src/dap.cc
    src/handshake.cc
    src/platform_win32.cc
    src/sha256.cc
)
vsdbg_proxy_common_options(vsdbg-proxy-tests)

add_test(NAME handshake_unit COMMAND vsdbg-proxy-tests)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    add_executable(vsdbg-proxy-fixture tests/fixture/main.cpp)
    vsdbg_proxy_common_options(vsdbg-proxy-fixture)
    target_compile_options(vsdbg-proxy-fixture PRIVATE -g -gcodeview -O0)
    target_link_options(vsdbg-proxy-fixture PRIVATE -fuse-ld=lld
        "-Wl,--pdb=${CMAKE_CURRENT_BINARY_DIR}/vsdbg-proxy-fixture.pdb")

    if(DEFINED ENV{VSDBG_PATH} AND EXISTS "$ENV{VSDBG_PATH}")
        set(VSDBG_PROXY_VSDBG_EXE_DEFAULT "$ENV{VSDBG_PATH}")
    else()
        set(VSDBG_PROXY_VSDBG_EXE_DEFAULT
            "${CMAKE_CURRENT_SOURCE_DIR}/cpptools-windows-x64/extension/debugAdapters/vsdbg/bin/vsdbg.exe")
    endif()
    set(VSDBG_PROXY_VSDBG_EXE
        "${VSDBG_PROXY_VSDBG_EXE_DEFAULT}"
        CACHE FILEPATH "Path to the real vsdbg.exe used by the E2E test")
    find_program(VSDBG_PROXY_PYTHON NAMES python python3)

    if(VSDBG_PROXY_PYTHON AND EXISTS "${VSDBG_PROXY_VSDBG_EXE}")
        add_test(NAME proxy_e2e
            COMMAND "${VSDBG_PROXY_PYTHON}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e.py"
                --proxy "$<TARGET_FILE:vsdbg-proxy>"
                --vsdbg "${VSDBG_PROXY_VSDBG_EXE}"
                --program "$<TARGET_FILE:vsdbg-proxy-fixture>"
                --source "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixture/main.cpp"
        )
    endif()
endif()
