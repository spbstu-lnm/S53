cmake_minimum_required(VERSION 3.25)

project(S53_SmtpTunnel VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(S53_STATIC_MINGW_RUNTIME "Link MinGW runtime libraries statically" ON)

add_library(s53_protocol
    common/protocol.cpp
)

target_include_directories(s53_protocol PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(s53_sender
    sender/main.cpp
    sender/smtp_sender.cpp
)
target_link_libraries(s53_sender PRIVATE s53_protocol)

if(WIN32)
    target_link_libraries(s53_sender PRIVATE ws2_32)
endif()

if(MINGW AND S53_STATIC_MINGW_RUNTIME)
    target_link_options(s53_sender PRIVATE -static -static-libgcc -static-libstdc++)
endif()

if(MSVC)
    target_compile_options(s53_protocol PRIVATE /W4 /permissive-)
    target_compile_options(s53_sender PRIVATE /W4 /permissive-)
else()
    target_compile_options(s53_protocol PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
    target_compile_options(s53_sender PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(s53_protocol_tests tests/protocol_tests.cpp)
    target_link_libraries(s53_protocol_tests PRIVATE s53_protocol)
    add_test(NAME protocol_tests COMMAND s53_protocol_tests)
endif()
