cmake_minimum_required(VERSION 3.25)

project(S53_SmtpTunnel VERSION 0.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(S53_STATIC_MINGW_RUNTIME "Link MinGW runtime libraries statically" ON)
option(S53_STATIC_LINUX_RUNTIME "Build Linux receiver programs as static executables" OFF)

add_library(s53_protocol
    common/protocol.cpp
)
target_include_directories(s53_protocol PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(s53_sender
    sender/main.cpp
    sender/smtp_sender.cpp
)
target_link_libraries(s53_sender PRIVATE s53_protocol)

add_library(s53_receiver_support
    receiver/http_client.cpp
    receiver/message_parser.cpp
)
target_link_libraries(s53_receiver_support PUBLIC s53_protocol)
target_include_directories(s53_receiver_support PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(s53_receiver
    receiver/main.cpp
)
target_link_libraries(s53_receiver PRIVATE s53_receiver_support)

add_executable(s53_syslog_collector
    collector/main.cpp
)
target_link_libraries(s53_syslog_collector PRIVATE s53_protocol)

add_library(s53_detector_core
    detector/smtp_detector.cpp
)
target_link_libraries(s53_detector_core PUBLIC s53_receiver_support)
target_include_directories(s53_detector_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

if(WIN32)
    add_executable(s53_detector
        detector/main.cpp
        detector/npcap_capture.cpp
    )
    target_link_libraries(s53_detector PRIVATE s53_detector_core)

    target_link_libraries(s53_sender PRIVATE ws2_32)
    target_link_libraries(s53_receiver_support PRIVATE ws2_32)
    target_link_libraries(s53_receiver PRIVATE ws2_32)
    target_link_libraries(s53_syslog_collector PRIVATE ws2_32)
endif()

if(MINGW AND S53_STATIC_MINGW_RUNTIME)
    foreach(target s53_sender s53_receiver s53_syslog_collector s53_detector)
        target_link_options(${target} PRIVATE -static -static-libgcc -static-libstdc++)
    endforeach()
endif()

if(UNIX AND NOT APPLE AND S53_STATIC_LINUX_RUNTIME)
    foreach(target s53_receiver s53_syslog_collector)
        target_link_options(${target} PRIVATE -static -static-libgcc -static-libstdc++)
    endforeach()
endif()

set(S53_WARNING_TARGETS
    s53_protocol
    s53_sender
    s53_receiver_support
    s53_receiver
    s53_syslog_collector
    s53_detector_core
)
if(WIN32)
    list(APPEND S53_WARNING_TARGETS s53_detector)
endif()
if(MSVC)
    foreach(target IN LISTS S53_WARNING_TARGETS)
        target_compile_options(${target} PRIVATE /W4 /permissive-)
    endforeach()
else()
    foreach(target IN LISTS S53_WARNING_TARGETS)
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
    endforeach()
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(s53_protocol_tests tests/protocol_tests.cpp)
    target_link_libraries(s53_protocol_tests PRIVATE s53_protocol)
    add_test(NAME protocol_tests COMMAND s53_protocol_tests)

    add_executable(s53_receiver_tests tests/receiver_tests.cpp)
    target_link_libraries(s53_receiver_tests PRIVATE s53_receiver_support)
    add_test(NAME receiver_tests COMMAND s53_receiver_tests)

    add_executable(s53_detector_tests tests/detector_tests.cpp)
    target_link_libraries(s53_detector_tests PRIVATE s53_detector_core)
    add_test(NAME detector_tests COMMAND s53_detector_tests)
endif()