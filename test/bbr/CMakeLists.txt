cmake_minimum_required(VERSION 3.14)
project(synapse_bbr_interop C)

option(BBR_TEST_MINIMAL "Test cumulative ACKs and the millisecond clock without SACK, RACK or timestamps" OFF)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "The interoperability test requires Linux network namespaces and TUN")
endif()

get_filename_component(lwip "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
file(GLOB core CONFIGURE_DEPENDS "${lwip}/src/core/*.c" "${lwip}/src/core/ipv4/*.c")
add_executable(bbr_sender sender.c ${core})
target_compile_features(bbr_sender PRIVATE c_std_11)
target_compile_definitions(bbr_sender PRIVATE _GNU_SOURCE)
if(BBR_TEST_MINIMAL)
    target_compile_definitions(bbr_sender PRIVATE BBR_TEST_MINIMAL=1)
endif()
target_include_directories(bbr_sender PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${lwip}/src/include"
    "${lwip}/contrib/ports/unix/port/include")
