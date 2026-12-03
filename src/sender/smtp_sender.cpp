#include "sender/smtp_sender.hpp"
#include "common/protocol.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <span>
#include <stdexcept>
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
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace s53 {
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

class TcpSocket {
public:
    TcpSocket(std::string_view host, std::uint16_t port)
    {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;

        addrinfo* addresses = nullptr;
        const auto service = std::to_string(port);
        const int lookup_result = getaddrinfo(std::string(host).c_str(), service.c_str(),
                                              &hints, &addresses);
        if (lookup_result != 0) {
#ifdef _WIN32
            throw std::runtime_error("getaddrinfo failed: " + std::to_string(lookup_result));
#else
            throw std::runtime_error(std::string("getaddrinfo failed: ") + gai_strerror(lookup_result));
#endif
        }

        for (auto* address = addresses; address != nullptr; address = address->ai_next) {
            const auto candidate = socket(address->ai_family, address->ai_socktype,
                                          address->ai_protocol);
            if (candidate == invalid_socket)
                continue;

            if (connect(candidate, address->ai_addr,
                        static_cast<
#ifdef _WIN32
                            int
#else
                            socklen_t
#endif
                        >(address->ai_addrlen)) == 0) {
                socket_ = candidate;
                break;
            }
            close_socket(candidate);
        }
        freeaddrinfo(addresses);

        if (socket_ == invalid_socket)
            throw std::runtime_error("Could not connect to SMTP server " +
                                     std::string(host) + ':' + service);
    }

    ~TcpSocket()
    {
        if (socket_ != invalid_socket)
            close_socket(socket_);
    }

    TcpSocket(const TcpSocket&) = delete;
    TcpSocket& operator=(const TcpSocket&) = delete;

    void send_all(std::string_view data) const
    {
        std::size_t sent = 0;
        while (sent < data.size()) {
#ifdef _WIN32
            const auto remaining = std::min(data.size() - sent,
                static_cast<std::size_t>(std::numeric_limits<int>::max()));
            const int count = ::send(socket_, data.data() + sent,
                                     static_cast<int>(remaining), 0);
#else
            const auto remaining = data.size() - sent;
#ifdef MSG_NOSIGNAL
            const auto count = ::send(socket_, data.data() + sent, remaining, MSG_NOSIGNAL);
#else
            const auto count = ::send(socket_, data.data() + sent, remaining, 0);
#endif
#endif
            if (count <= 0)
                throw std::runtime_error("SMTP socket send failed");
            sent += static_cast<std::size_t>(count);
        }
    }

    [[nodiscard]] std::string read_line() const
    {
        std::string line;
        char ch = '\0';
        while (true) {
#ifdef _WIN32
            const int count = recv(socket_, &ch, 1, 0);
#else
            const auto count = recv(socket_, &ch, 1, 0);
#endif
            if (count <= 0)
                throw std::runtime_error("SMTP server closed the connection");
            line.push_back(ch);
            if (ch == '\n')
                return line;
            if (line.size() > 8192U)
                throw std::runtime_error("SMTP response line is too long");
        }
    }

private:
    NativeSocket socket_{invalid_socket};
};

struct SmtpResponse {
    int code{};
    std::string text;
};

[[nodiscard]] SmtpResponse read_response(const TcpSocket& socket)
{
    SmtpResponse response;
    bool first_line = true;
    while (true) {
        const auto line = socket.read_line();
        if (line.size() < 4U || line[0] < '0' || line[0] > '9' ||
            line[1] < '0' || line[1] > '9' || line[2] < '0' || line[2] > '9')
            throw std::runtime_error("Malformed SMTP response: " + line);

        const int code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
        if (first_line) {
            response.code = code;
            first_line = false;
        } else if (code != response.code) {
            throw std::runtime_error("Inconsistent multiline SMTP response");
        }

        response.text += line;
        if (line[3] != '-')
            return response;
    }
}

void expect_response(const TcpSocket& socket, int expected, std::string_view operation)
{
    const auto response = read_response(socket);
    if (response.code != expected)
        throw std::runtime_error(std::string(operation) + " failed; SMTP " +
                                 std::to_string(response.code) + ": " + response.text);
}

[[nodiscard]] std::string base64_mime(std::span<const std::byte> bytes)
{
    const auto encoded = base64_encode(bytes);
    std::string result;
    result.reserve(encoded.size() + encoded.size() / 76U * 2U + 2U);
    for (std::size_t offset = 0; offset < encoded.size(); offset += 76U) {
        result.append(encoded, offset, std::min<std::size_t>(76U, encoded.size() - offset));
        result += "\r\n";
    }
    return result;
}

[[nodiscard]] std::string make_mime_message(const SmtpSenderConfig& config,
                                            std::span<const std::byte> attachment,
                                            std::size_t index)
{
    const std::string boundary = "s53-boundary-" + std::to_string(index);
    std::ostringstream message;
    message << "From: <" << config.sender << ">\r\n"
            << "To: <" << config.recipient << ">\r\n"
            << "Subject: S53 laboratory event\r\n"
            << "MIME-Version: 1.0\r\n"
            << "Content-Type: multipart/mixed; boundary=\"" << boundary << "\"\r\n"
            << "\r\n"
            << "--" << boundary << "\r\n"
            << "Content-Type: text/plain; charset=UTF-8\r\n"
            << "Content-Transfer-Encoding: 7bit\r\n\r\n"
            << "S53 SMTP tunnel laboratory message.\r\n"
            << "--" << boundary << "\r\n"
            << "Content-Type: application/octet-stream; name=\"event.bin\"\r\n"
            << "Content-Transfer-Encoding: base64\r\n"
            << "Content-Disposition: attachment; filename=\"event.bin\"\r\n\r\n"
            << base64_mime(attachment)
            << "--" << boundary << "--\r\n";
    return message.str();
}

[[nodiscard]] std::string make_timestamp(std::chrono::system_clock::time_point time)
{
    const auto time_value = std::chrono::system_clock::to_time_t(time);
    std::tm utc{};
#ifdef _WIN32
    if (gmtime_s(&utc, &time_value) != 0)
        throw std::runtime_error("Could not convert system time to UTC");
#else
    if (gmtime_r(&time_value, &utc) == nullptr)
        throw std::runtime_error("Could not convert system time to UTC");
#endif
    std::ostringstream output;
    output << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
    return output.str();
}

[[nodiscard]] SyslogMessage make_event(std::size_t index)
{
    constexpr std::array<std::string_view, 4> ids{
        "EVENT01", "EVENT02", "EVENT03", "EVENT04"
    };
    constexpr std::array<std::string_view, 4> texts{
        "First test event", "Second test event",
        "Third test event", "Fourth test event"
    };

    return SyslogMessage{
        .priority = 134,
        .timestamp = make_timestamp(std::chrono::system_clock::now() +
                                    std::chrono::seconds(index)),
        .hostname = "vm1",
        .app_name = "s53-agent",
        .proc_id = "1001",
        .msg_id = std::string(ids.at(index)),
        .structured_data = "-",
        .message = std::string(texts.at(index))
    };
}

void smtp_send_one(const SmtpSenderConfig& config, std::string_view mime_message)
{
    SocketRuntime runtime;
    TcpSocket socket(config.server, config.port);

    expect_response(socket, 220, "SMTP greeting");
    socket.send_all("EHLO s53-lab\r\n");
    expect_response(socket, 250, "EHLO");

    socket.send_all("MAIL FROM:<" + config.sender + ">\r\n");
    expect_response(socket, 250, "MAIL FROM");

    socket.send_all("RCPT TO:<" + config.recipient + ">\r\n");
    const auto recipient = read_response(socket);
    if (recipient.code != 250 && recipient.code != 251)
        throw std::runtime_error("RCPT TO failed; SMTP " + std::to_string(recipient.code) +
                                 ": " + recipient.text);

    socket.send_all("DATA\r\n");
    expect_response(socket, 354, "DATA");

    std::string data;
    data.reserve(mime_message.size() + 16U);
    bool line_start = true;
    for (const char ch : mime_message) {
        if (line_start && ch == '.')
            data.push_back('.');
        data.push_back(ch);
        line_start = ch == '\n';
    }
    if (!data.ends_with("\r\n"))
        data += "\r\n";
    data += ".\r\n";

    socket.send_all(data);
    expect_response(socket, 250, "Message submission");

    // The detector may install the outbound block immediately after this 250.
    // QUIT is best-effort; the server has already accepted the message.
    try {
        socket.send_all("QUIT\r\n");
    } catch (const std::exception&) {
        // Do not report a failed submission after the server returned 250.
    }
}

} // namespace

SmtpSender::SmtpSender(SmtpSenderConfig config)
    : config_(std::move(config))
{
    if (config_.server.empty())
        throw std::invalid_argument("SMTP server must not be empty");
    if (config_.sender.empty() || config_.recipient.empty())
        throw std::invalid_argument("SMTP sender and recipient must not be empty");
    if (config_.interval.count() < 0)
        throw std::invalid_argument("Interval must not be negative");
}

void SmtpSender::send_series(SendMode mode) const
{
    for (std::size_t index = 0; index < 4U; ++index) {
        const auto event = make_event(index);
        const auto syslog_text = serialize_syslog(event);
        std::vector<std::byte> attachment;

        if (mode == SendMode::control) {
            attachment = to_bytes(syslog_text);
        } else {
            const UdpDatagram datagram{
                .source_port = 43000,
                .destination_port = 5514,
                .payload = to_bytes(syslog_text)
            };
            auto encoded = serialize_udp(datagram);
            if (!encoded)
                throw std::runtime_error(encoded.error());
            attachment = std::move(*encoded);
        }

        const auto mime_message = make_mime_message(config_, attachment, index + 1U);
        smtp_send_one(config_, mime_message);
        std::cout << '[' << (index + 1U) << "/4] SMTP accepted " << event.msg_id
                  << " (250) at " << event.timestamp << '\n';

        if (index + 1U < 4U && config_.interval.count() > 0)
            std::this_thread::sleep_for(config_.interval);
    }
}

} // namespace s53
