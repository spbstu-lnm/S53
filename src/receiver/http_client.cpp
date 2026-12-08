#include "receiver/http_client.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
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
#include <netinet/in.h>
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
        socket_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (socket_ == invalid_socket)
            throw std::runtime_error("Could not create HTTP socket");

#ifdef _WIN32
        const DWORD timeout_ms = 10000;
        setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
        setsockopt(socket_, SOL_SOCKET, SO_SNDTIMEO,
                   reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
#else
        const timeval timeout{.tv_sec = 10, .tv_usec = 0};
        setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(socket_, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
#endif

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        const std::string host_text(host);
#ifdef _WIN32
        const int address_result = InetPtonA(AF_INET, host_text.c_str(), &address.sin_addr);
#else
        const int address_result = inet_pton(AF_INET, host_text.c_str(), &address.sin_addr);
#endif
        if (address_result != 1) {
            close_socket(socket_);
            socket_ = invalid_socket;
            throw std::invalid_argument("HTTP host must be an IPv4 address");
        }

        if (connect(socket_, reinterpret_cast<const sockaddr*>(&address),
                    static_cast<
#ifdef _WIN32
                        int
#else
                        socklen_t
#endif
                    >(sizeof(address))) != 0) {
            close_socket(socket_);
            socket_ = invalid_socket;
            throw std::runtime_error("Could not connect to HTTP server " + host_text + ':' +
                                     std::to_string(port));
        }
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
            const auto count = ::send(socket_, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
#endif
            if (count <= 0)
                throw std::runtime_error("HTTP socket send failed");
            sent += static_cast<std::size_t>(count);
        }
    }

    [[nodiscard]] std::string receive_all() const
    {
        constexpr std::size_t max_response_size = 16U * 1024U * 1024U;
        std::string response;
        std::array<char, 8192> buffer{};
        while (true) {
#ifdef _WIN32
            const int count = recv(socket_, buffer.data(), static_cast<int>(buffer.size()), 0);
#else
            const auto count = recv(socket_, buffer.data(), buffer.size(), 0);
#endif
            if (count == 0)
                break;
            if (count < 0)
                throw std::runtime_error("HTTP socket receive failed or timed out");
            const auto size = static_cast<std::size_t>(count);
            if (response.size() > max_response_size - size)
                throw std::runtime_error("HTTP response exceeds the 16 MiB limit");
            response.append(buffer.data(), size);
        }
        return response;
    }

private:
    NativeSocket socket_{invalid_socket};
};

[[nodiscard]] std::string lower_ascii(std::string_view value)
{
    std::string result(value);
    for (char& ch : result)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return result;
}

[[nodiscard]] std::string_view trim(std::string_view value)
{
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t' ||
                              value.front() == '\r' || value.front() == '\n'))
        value.remove_prefix(1);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t' ||
                              value.back() == '\r' || value.back() == '\n'))
        value.remove_suffix(1);
    return value;
}

[[nodiscard]] std::string decode_chunked(std::string_view body)
{
    std::string decoded;
    std::size_t position = 0;
    while (true) {
        const auto line_end = body.find("\r\n", position);
        if (line_end == std::string_view::npos)
            throw std::runtime_error("Malformed chunked HTTP response");
        auto size_text = body.substr(position, line_end - position);
        if (const auto extension = size_text.find(';'); extension != std::string_view::npos)
            size_text = size_text.substr(0, extension);
        std::size_t chunk_size = 0;
        const auto [end, error] = std::from_chars(size_text.data(), size_text.data() + size_text.size(),
                                                  chunk_size, 16);
        if (error != std::errc{} || end != size_text.data() + size_text.size())
            throw std::runtime_error("Invalid chunk size in HTTP response");
        position = line_end + 2U;
        if (chunk_size == 0U)
            return decoded;
        if (chunk_size > body.size() - position || body.size() - position - chunk_size < 2U)
            throw std::runtime_error("Truncated chunk in HTTP response");
        decoded.append(body.substr(position, chunk_size));
        position += chunk_size;
        if (body.substr(position, 2U) != "\r\n")
            throw std::runtime_error("Malformed chunk terminator in HTTP response");
        position += 2U;
    }
}

struct ParsedResponse {
    int status{};
    std::string body;
};

[[nodiscard]] ParsedResponse parse_response(std::string response)
{
    const auto header_end = response.find("\r\n\r\n");
    if (header_end == std::string::npos)
        throw std::runtime_error("HTTP response has no header/body separator");

    const std::string_view header_block(response.data(), header_end);
    const auto status_end = header_block.find("\r\n");
    const auto status_line = header_block.substr(0, status_end);
    const auto status_space = status_line.find(' ');
    if (status_space == std::string_view::npos || status_line.size() < status_space + 4U)
        throw std::runtime_error("Malformed HTTP status line");

    int status = 0;
    const auto code_text = status_line.substr(status_space + 1U, 3U);
    const auto [code_end, code_error] = std::from_chars(code_text.data(),
        code_text.data() + code_text.size(), status);
    if (code_error != std::errc{} || code_end != code_text.data() + code_text.size())
        throw std::runtime_error("Invalid HTTP status code");

    std::string transfer_encoding;
    std::optional<std::size_t> content_length;
    std::size_t line_position = status_end == std::string_view::npos
        ? header_block.size() : status_end + 2U;
    while (line_position < header_block.size()) {
        const auto line_end = header_block.find("\r\n", line_position);
        const auto line = header_block.substr(line_position,
            line_end == std::string_view::npos ? header_block.size() - line_position
                                               : line_end - line_position);
        const auto separator = line.find(':');
        if (separator != std::string_view::npos) {
            const auto name = lower_ascii(trim(line.substr(0, separator)));
            const auto value = trim(line.substr(separator + 1U));
            if (name == "transfer-encoding")
                transfer_encoding = lower_ascii(value);
            else if (name == "content-length") {
                std::size_t length = 0;
                const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), length);
                if (error != std::errc{} || end != value.data() + value.size())
                    throw std::runtime_error("Invalid HTTP Content-Length");
                content_length = length;
            }
        }
        if (line_end == std::string_view::npos)
            break;
        line_position = line_end + 2U;
    }

    std::string body = response.substr(header_end + 4U);
    if (transfer_encoding.find("chunked") != std::string::npos) {
        body = decode_chunked(body);
    } else if (content_length) {
        if (body.size() < *content_length)
            throw std::runtime_error("Truncated HTTP response body");
        body.resize(*content_length);
    }
    return ParsedResponse{.status = status, .body = std::move(body)};
}

} // namespace

HttpClient::HttpClient(std::string base_url)
{
    constexpr std::string_view scheme = "http://";
    if (!base_url.starts_with(scheme))
        throw std::invalid_argument("Only plain HTTP URLs are supported (expected http://)");
    base_url.erase(0, scheme.size());
    if (const auto slash = base_url.find('/'); slash != std::string::npos)
        base_url.resize(slash);
    if (base_url.empty())
        throw std::invalid_argument("HTTP base URL has no host");

    const auto colon = base_url.rfind(':');
    if (colon == std::string::npos) {
        host_ = std::move(base_url);
        return;
    }

    host_ = base_url.substr(0, colon);
    const auto port_text = std::string_view(base_url).substr(colon + 1U);
    unsigned int port = 0;
    const auto [end, error] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
    if (host_.empty() || error != std::errc{} || end != port_text.data() + port_text.size() ||
        port == 0U || port > 65535U)
        throw std::invalid_argument("Invalid HTTP base URL port");
    port_ = static_cast<std::uint16_t>(port);
}

std::string HttpClient::get(std::string_view path) const
{
    if (path.empty() || path.front() != '/')
        throw std::invalid_argument("HTTP path must start with '/'");

    SocketRuntime runtime;
    TcpSocket socket(host_, port_);
    const auto host_header = host_ + ':' + std::to_string(port_);
    const std::string request = "GET " + std::string(path) + " HTTP/1.1\r\n" +
                                "Host: " + host_header + "\r\n" +
                                "Accept: application/json, message/rfc822, application/octet-stream, */*\r\n" +
                                "Connection: close\r\n\r\n";
    socket.send_all(request);
    auto response = parse_response(socket.receive_all());
    if (response.status != 200)
        throw std::runtime_error("HTTP GET " + std::string(path) + " returned status " +
                                 std::to_string(response.status) + ": " + response.body);
    return std::move(response.body);
}

} // namespace s53