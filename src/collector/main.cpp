#include "common/protocol.hpp"

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <span>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

#ifdef _WIN32
using NativeSocket = SOCKET;
constexpr NativeSocket invalid_socket = INVALID_SOCKET;
#else
using NativeSocket = int;
constexpr NativeSocket invalid_socket = -1;
#endif

class SocketRuntime {
public:
    SocketRuntime()
    {
#ifdef _WIN32
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
            throw std::runtime_error("WSAStartup failed");
#endif
    }

    ~SocketRuntime()
    {
#ifdef _WIN32
        WSACleanup();
#endif
    }

    SocketRuntime(const SocketRuntime&) = delete;
    SocketRuntime& operator=(const SocketRuntime&) = delete;
};

void close_socket(NativeSocket socket)
{
#ifdef _WIN32
    closesocket(socket);
#else
    close(socket);
#endif
}

[[nodiscard]] std::uint16_t parse_port(std::string_view text)
{
    unsigned int value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() ||
        value == 0U || value > 65535U)
        throw std::invalid_argument("Invalid UDP port: " + std::string(text));
    return static_cast<std::uint16_t>(value);
}

void print_usage(std::string_view program)
{
    std::cerr << "Usage: " << program << " [bind-address=127.0.0.1] [port=5514]\n";
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc > 3) {
        print_usage(argv[0]);
        return 2;
    }

    try {
        const std::string address_text = argc >= 2 ? argv[1] : "127.0.0.1";
        const auto port = argc >= 3 ? parse_port(argv[2]) : static_cast<std::uint16_t>(5514);

        SocketRuntime runtime;
        const NativeSocket socket_handle = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (socket_handle == invalid_socket)
            throw std::runtime_error("Could not create UDP socket");

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
#ifdef _WIN32
        const int address_result = InetPtonA(AF_INET, address_text.c_str(), &address.sin_addr);
#else
        const int address_result = inet_pton(AF_INET, address_text.c_str(), &address.sin_addr);
#endif
        if (address_result != 1) {
            close_socket(socket_handle);
            throw std::invalid_argument("Bind address must be an IPv4 address");
        }

        if (bind(socket_handle, reinterpret_cast<const sockaddr*>(&address),
                 static_cast<
#ifdef _WIN32
                     int
#else
                     socklen_t
#endif
                 >(sizeof(address))) != 0) {
            close_socket(socket_handle);
            throw std::runtime_error("Could not bind UDP collector socket");
        }

        std::cout << "Syslog collector listening on " << address_text << ':' << port << std::endl;
        std::array<std::byte, 65535> buffer{};
        while (true) {
            sockaddr_in sender{};
#ifdef _WIN32
            int sender_length = sizeof(sender);
            const int received = recvfrom(socket_handle,
                reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0,
                reinterpret_cast<sockaddr*>(&sender), &sender_length);
#else
            socklen_t sender_length = sizeof(sender);
            const auto received = recvfrom(socket_handle, buffer.data(), buffer.size(), 0,
                reinterpret_cast<sockaddr*>(&sender), &sender_length);
#endif
            if (received < 0) {
#ifndef _WIN32
                if (errno == EINTR)
                    continue;
#endif
                close_socket(socket_handle);
                throw std::runtime_error("UDP receive failed");
            }

            const auto bytes = std::span<const std::byte>(buffer.data(),
                static_cast<std::size_t>(received));
            const auto text = s53::to_string(bytes);
            const auto parsed = s53::parse_syslog(text);
            if (parsed) {
                std::cout << "[" << received << " bytes] MSGID=" << parsed->msg_id
                          << " " << text << std::endl;
            } else {
                std::cout << "[" << received << " bytes] Invalid Syslog: "
                          << parsed.error() << " | " << text << std::endl;
            }
        }
    } catch (const std::exception& error) {
        std::cerr << "Syslog collector error: " << error.what() << std::endl;
        return 1;
    }
}