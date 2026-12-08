#include "common/protocol.hpp"
#include "receiver/http_client.hpp"
#include "receiver/message_parser.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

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

[[nodiscard]] long long parse_poll_interval(std::string_view text)
{
    long long value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value < 100 || value > 60000)
        throw std::invalid_argument("Poll interval must be between 100 and 60000 ms");
    return value;
}

void print_usage(std::string_view program)
{
    std::cerr << "Usage: " << program
              << " [api-base-url=http://127.0.0.1:80]"
                 " [sender-filter=agent@lab.local]"
                 " [syslog-host=127.0.0.1] [syslog-port=5514] [poll-ms=1000]\n";
}

class UdpForwarder {
public:
    UdpForwarder(std::string host, std::uint16_t port)
        : host_(std::move(host)), port_(port)
    {
        socket_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (socket_ == invalid_socket)
            throw std::runtime_error("Could not create UDP forwarding socket");

        destination_.sin_family = AF_INET;
        destination_.sin_port = htons(port_);
#ifdef _WIN32
        const int result = InetPtonA(AF_INET, host_.c_str(), &destination_.sin_addr);
#else
        const int result = inet_pton(AF_INET, host_.c_str(), &destination_.sin_addr);
#endif
        if (result != 1) {
            close_socket(socket_);
            socket_ = invalid_socket;
            throw std::invalid_argument("Syslog host must be an IPv4 address");
        }
    }

    ~UdpForwarder()
    {
        if (socket_ != invalid_socket)
            close_socket(socket_);
    }

    UdpForwarder(const UdpForwarder&) = delete;
    UdpForwarder& operator=(const UdpForwarder&) = delete;

    void send(std::span<const std::byte> payload) const
    {
#ifdef _WIN32
        const int sent = sendto(socket_, reinterpret_cast<const char*>(payload.data()),
            static_cast<int>(payload.size()), 0,
            reinterpret_cast<const sockaddr*>(&destination_), sizeof(destination_));
#else
        const auto sent = sendto(socket_, payload.data(), payload.size(), 0,
            reinterpret_cast<const sockaddr*>(&destination_), sizeof(destination_));
#endif
        if (sent < 0 || static_cast<std::size_t>(sent) != payload.size())
            throw std::runtime_error("Could not forward Syslog UDP datagram");
    }

private:
    std::string host_;
    std::uint16_t port_{};
    NativeSocket socket_{invalid_socket};
    sockaddr_in destination_{};
};

[[nodiscard]] std::string lower_ascii(std::string_view value)
{
    std::string result(value);
    for (char& ch : result)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return result;
}

[[nodiscard]] bool sender_matches(std::string_view from, std::string_view filter)
{
    return lower_ascii(from).find(lower_ascii(filter)) != std::string::npos;
}

void process_message(const s53::HttpClient& http,
                     const s53::MessageSummary& summary,
                     std::string_view sender_filter,
                     std::uint16_t syslog_port,
                     const UdpForwarder& forwarder)
{
    if (!sender_matches(summary.from, sender_filter))
        return;

    const auto eml = http.get("/api/messages/" + summary.id + "/download");
    const auto attachment = s53::extract_event_attachment(eml);
    if (!attachment)
        throw std::runtime_error("Could not extract event.bin from message " + summary.id +
                                 ": " + attachment.error());

    const auto udp = s53::parse_udp(*attachment);
    if (!udp) {
        std::cout << "Ignored message " << summary.id
                  << ": attachment is not a valid UDP datagram (" << udp.error() << ")\n";
        return;
    }
    if (udp->destination_port != syslog_port) {
        std::cout << "Ignored message " << summary.id << ": embedded UDP destination port is "
                  << udp->destination_port << ", expected " << syslog_port << std::endl;
        return;
    }

    const auto syslog_text = s53::to_string(udp->payload);
    const auto syslog = s53::parse_syslog(syslog_text);
    if (!syslog)
        throw std::runtime_error("Message " + summary.id +
                                 " contains invalid Syslog: " + syslog.error());

    forwarder.send(udp->payload);
    std::cout << "Forwarded " << syslog->msg_id << " from embedded UDP port "
              << udp->source_port << " to 127.0.0.1:" << syslog_port << std::endl;
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc > 6) {
        print_usage(argv[0]);
        return 2;
    }

    try {
        const std::string api_url = argc >= 2 ? argv[1] : "http://127.0.0.1:80";
        const std::string sender_filter = argc >= 3 ? argv[2] : "agent@lab.local";
        const std::string syslog_host = argc >= 4 ? argv[3] : "127.0.0.1";
        const auto syslog_port = argc >= 5 ? parse_port(argv[4]) : static_cast<std::uint16_t>(5514);
        const auto poll_interval = argc >= 6
            ? std::chrono::milliseconds(parse_poll_interval(argv[5]))
            : std::chrono::milliseconds(1000);
        if (sender_filter.empty())
            throw std::invalid_argument("Sender filter must not be empty");

        s53::HttpClient http(api_url);
        SocketRuntime runtime;
        UdpForwarder forwarder(syslog_host, syslog_port);

        std::string last_seen_id;
        const auto initial = s53::parse_message_summaries(http.get("/api/messages/new?pageSize=1"));
        if (!initial)
            throw std::runtime_error("Could not read initial smtp4dev message list: " + initial.error());
        if (!initial->empty())
            last_seen_id = initial->front().id;

        std::cout << "SMTP receiver polling " << api_url
                  << "; forwarding Syslog to " << syslog_host << ':' << syslog_port
                  << "; sender filter: " << sender_filter << std::endl;
        std::cout << (last_seen_id.empty()
            ? "No existing messages; waiting for new mail\n"
            : "Skipping existing messages; cursor=" + last_seen_id + "\n");

        while (true) {
            try {
                std::string path = "/api/messages/new?pageSize=1000";
                if (!last_seen_id.empty())
                    path += "&lastSeenMessageId=" + last_seen_id;

                const auto summaries = s53::parse_message_summaries(http.get(path));
                if (!summaries)
                    throw std::runtime_error("Could not parse smtp4dev message list: " + summaries.error());

                if (!summaries->empty()) {
                    const auto newest_id = summaries->front().id;
                    for (auto iterator = summaries->rbegin(); iterator != summaries->rend(); ++iterator) {
                        try {
                            process_message(http, *iterator, sender_filter, syslog_port, forwarder);
                        } catch (const std::exception& error) {
                            std::cerr << "Message " << iterator->id << " failed: " << error.what() << std::endl;
                        }
                    }
                    last_seen_id = newest_id;
                }
            } catch (const std::exception& error) {
                std::cerr << "Receiver polling error: " << error.what() << std::endl;
            }

            std::this_thread::sleep_for(poll_interval);
        }
    } catch (const std::exception& error) {
        std::cerr << "SMTP receiver error: " << error.what() << std::endl;
        return 1;
    }
}