cmake_minimum_required(VERSION 3.14)
project(synapse_instances C)

enable_testing()
set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

# Filelists.cmake also generates headers and documentation in the source
# checkout. These tests use the checked-in headers from a read-only tree.
get_filename_component(lwip "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
file(GLOB core CONFIGURE_DEPENDS
    "${lwip}/src/core/*.c"
    "${lwip}/src/core/ipv4/*.c"
    "${lwip}/src/core/ipv6/*.c")

function(add_raw_test name entry multi shared ack)
    add_executable(${name} ${entry} ${core} "${lwip}/src/netif/ethernet.c")
    target_compile_features(${name} PRIVATE c_std_11)
    target_include_directories(${name} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${lwip}/src/include"
        "${lwip}/contrib/ports/unix/port/include")
    target_compile_definitions(${name} PRIVATE
        LWIP_MULTI_INSTANCE=${multi}
        LWIP_INSTANCE_SHARED_MEMORY=${shared}
        LWIP_TCP_ACK_BATCH=${ack})
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 30)
endfunction()

function(add_stack_test name multi shared ack)
    add_raw_test(${name} main.c ${multi} ${shared} ${ack})
    target_sources(${name} PRIVATE ack.c)
    if(multi)
        target_sources(${name} PRIVATE instance.c parallel.c)
        target_link_libraries(${name} PRIVATE Threads::Threads)
        if(NOT shared)
            target_sources(${name} PRIVATE allocator.c)
        endif()
    endif()
endfunction()

add_stack_test(singleton     0 0 0)
add_stack_test(singleton_ack 0 0 1)
add_stack_test(private       1 0 0)
add_stack_test(private_ack   1 0 1)
add_stack_test(shared        1 1 0)
add_stack_test(shared_ack    1 1 1)
foreach(name IN ITEMS singleton private shared)
    target_compile_definitions(${name} PRIVATE LWIP_TCP_PCB_NUM_EXT_ARGS=1)
endforeach()
foreach(name IN ITEMS private shared)
    target_compile_definitions(${name} PRIVATE LWIP_ALTCP=1)
    target_sources(${name} PRIVATE "${lwip}/src/apps/http/altcp_proxyconnect.c")
endforeach()

add_raw_test(shared_pools main.c 1 1 0)
target_sources(shared_pools PRIVATE pools.c)
target_compile_definitions(shared_pools PRIVATE
    TEST_SHARED_POOLS=1 MEM_USE_POOLS=1 MEMP_USE_CUSTOM_POOLS=1)
target_include_directories(shared_pools PRIVATE "${lwip}/contrib/examples/example_app")
target_link_libraries(shared_pools PRIVATE Threads::Threads)

# Sender loss recovery is independent of receiver SACK reporting and ACK batching.
function(add_sender_test name multi shared ack rack)
    add_raw_test(${name} main.c ${multi} ${shared} ${ack})
    target_sources(${name} PRIVATE rack.c)
    target_compile_definitions(${name} PRIVATE
        TEST_TCP_RECOVERY=1 LWIP_TCP_SACK_IN=1 LWIP_TCP_RACK=${rack} ${ARGN})
    if(rack)
        target_sources(${name} PRIVATE rack_timer.c)
    endif()
    if(shared)
        target_link_libraries(${name} PRIVATE Threads::Threads)
    endif()
endfunction()

add_sender_test(sack_in     0 0 0 0 LWIP_TCP_SACK_OUT=0)
add_sender_test(rack        0 0 0 1 LWIP_TCP_TIMESTAMPS=1)
add_sender_test(rack_no_ts  1 0 0 1 LWIP_TCP_SACK_OUT=0 LWIP_TCP_TIMESTAMPS=0 LWIP_WND_SCALE=0)
add_sender_test(rack_ack    1 1 1 1 LWIP_TCP_TIMESTAMPS=1)
add_sender_test(rack_manual 0 0 1 1 LWIP_TIMERS=0 LWIP_NOASSERT=1)

# Exercise pacing without a controller, each controller in isolation, and
# the per-connection choice with both compiled in. A port can supply its
# own microsecond clock or rely on the wrapping sys_now() clock.
function(add_cc_test name multi shared ack bbr bbr3)
    add_raw_test(${name} main.c ${multi} ${shared} ${ack})
    target_sources(${name} PRIVATE pacing.c)
    target_compile_definitions(${name} PRIVATE TEST_TCP_CC=1 LWIP_TCP_PACING=1
        LWIP_TCP_BBR=${bbr} LWIP_TCP_BBR3=${bbr3} ${ARGN})
    if(bbr OR bbr3)
        target_sources(${name} PRIVATE rate.c congestion.c)
    endif()
    if(bbr)
        target_sources(${name} PRIVATE bbr.c)
    endif()
    if(bbr3)
        target_sources(${name} PRIVATE bbr3.c)
    endif()
    if(shared)
        target_link_libraries(${name} PRIVATE Threads::Threads)
    endif()
endfunction()

add_cc_test(pacing        0 0 0 0 0)
add_cc_test(pacing_manual 0 0 0 0 0 LWIP_TIMERS=0)
add_cc_test(pacing_instance_manual 1 0 0 0 0 TEST_CLOCK_US=1 LWIP_TIMERS=0)
add_cc_test(bbr           0 0 0 1 0 TCP_DEFAULT_CC=TCP_CC_BBR LWIP_WND_SCALE=0)
add_cc_test(bbr3          1 0 0 0 1 TCP_DEFAULT_CC=TCP_CC_BBR3 TEST_CLOCK_US=1
    LWIP_TCP_SACK_IN=1 LWIP_TCP_SACK_OUT=0)
add_cc_test(bbr_both      1 1 1 1 1 TEST_CLOCK_US=1 LWIP_TCP_SACK_IN=1
    LWIP_TCP_RACK=1 LWIP_TCP_TIMESTAMPS=1 TEST_BBR_FLOW=1)
target_sources(bbr_both PRIVATE bbr_flow.c)
add_cc_test(bbr_manual    0 0 0 1 1 LWIP_TIMERS=0 LWIP_TCP_SACK_IN=1 LWIP_TCP_RACK=1)

add_stack_test(single_netif  1 0 1)
target_compile_definitions(single_netif PRIVATE LWIP_SINGLE_NETIF=1 LWIP_NOASSERT=1)

add_raw_test(custom_slot slot.c 1 0 1)
target_compile_definitions(custom_slot PRIVATE TEST_CUSTOM_SLOT=1 LWIP_TIMERS=0)

add_stack_test(optional      1 0 1)
target_compile_definitions(optional PRIVATE LWIP_INSTANCE_EXTRA_NETIFS=1)
add_raw_test(optional_manual main.c 1 0 1)
target_compile_definitions(optional_manual PRIVATE
    LWIP_INSTANCE_EXTRA_NETIFS=1 LWIP_TIMERS=0 LWIP_NUM_NETIF_CLIENT_DATA=0)
target_sources(optional_manual PRIVATE ack.c allocator.c)
set(optional_sources optional.c
    "${lwip}/src/netif/bridgeif.c"
    "${lwip}/src/netif/bridgeif_fdb.c"
    "${lwip}/src/netif/lowpan6.c"
    "${lwip}/src/netif/lowpan6_common.c"
    "${lwip}/src/netif/lowpan6_ble.c"
    "${lwip}/src/netif/zepif.c")
target_sources(optional PRIVATE ${optional_sources})
target_sources(optional_manual PRIVATE ${optional_sources})

add_stack_test(shared_ppp    1 1 1)
file(GLOB ppp CONFIGURE_DEPENDS
    "${lwip}/src/netif/ppp/*.c"
    "${lwip}/src/netif/ppp/polarssl/*.c")
target_sources(shared_ppp PRIVATE ppp.c ${ppp})
target_compile_definitions(shared_ppp PRIVATE
    PPP_SUPPORT=1 PPPOE_SUPPORT=1 PPPOL2TP_SUPPORT=1 PPP_IPV6_SUPPORT=1
    PAP_SUPPORT=1 CHAP_SUPPORT=1 MD5_SUPPORT=1 MEMP_NUM_PPP_PCB=2)

# Build the documented example with its own minimal options and no sockets.
set(example "${lwip}/contrib/examples/instances")
foreach(name IN ITEMS instance_example instance_example_mss1460)
    add_executable(${name} "${example}/main.c" ${core})
    target_compile_features(${name} PRIVATE c_std_11)
    target_include_directories(${name} PRIVATE
        "${example}" "${lwip}/src/include" "${lwip}/contrib/ports/unix/port/include")
    add_test(NAME ${name} COMMAND ${name})
endforeach()
# At MSS 1460 only three of the four segments fit in the initial window.
target_compile_definitions(instance_example_mss1460 PRIVATE TCP_MSS=1460)

# The Unix mailbox fixture wraps the clock and thread entry with GNU ld.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang)$")
    function(add_wakeup_test name)
        add_executable(${name} threaded/rack_wakeup.c ${core}
            "${lwip}/src/api/tcpip.c"
            "${lwip}/contrib/ports/unix/port/sys_arch.c")
        target_compile_features(${name} PRIVATE c_std_11)
        target_include_directories(${name} PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/threaded"
            "${lwip}/src/include"
            "${lwip}/contrib/ports/unix/port/include")
        target_link_libraries(${name} PRIVATE Threads::Threads)
        target_link_options(${name} PRIVATE
            "LINKER:--wrap=sys_now,--wrap=sys_thread_new,--wrap=sys_arch_mbox_fetch")
        add_test(NAME ${name}_infinite COMMAND ${name})
        add_test(NAME ${name}_finite COMMAND ${name} finite)
        set_tests_properties(${name}_infinite ${name}_finite PROPERTIES TIMEOUT 15)
    endfunction()
    add_wakeup_test(rack_wakeup)
    add_wakeup_test(connect_wakeup)
    target_compile_definitions(connect_wakeup PRIVATE
        TEST_CONNECT_WAKEUP=1 LWIP_TCP_RACK=0 MEMP_NUM_SYS_TIMEOUT=4)
    add_wakeup_test(pacing_wakeup)
    target_compile_definitions(pacing_wakeup PRIVATE LWIP_TCP_PACING=1)
endif()
