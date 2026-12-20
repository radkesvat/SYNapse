cmake_minimum_required(VERSION 3.14)
project(synapse_instances C)

enable_testing()

# Filelists.cmake also generates headers and documentation in the source
# checkout. These tests use the checked-in headers from a read-only tree.
get_filename_component(lwip "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
file(GLOB core CONFIGURE_DEPENDS
    "${lwip}/src/core/*.c"
    "${lwip}/src/core/ipv4/*.c"
    "${lwip}/src/core/ipv6/*.c")

function(add_stack_test name ack)
    add_executable(${name} main.c ack.c ${core} "${lwip}/src/netif/ethernet.c")
    target_compile_features(${name} PRIVATE c_std_11)
    target_include_directories(${name} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${lwip}/src/include"
        "${lwip}/contrib/ports/unix/port/include")
    target_compile_definitions(${name} PRIVATE
        LWIP_TCP_ACK_BATCH=${ack})
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 30)
endfunction()

add_stack_test(singleton     0)
add_stack_test(singleton_ack 1)
