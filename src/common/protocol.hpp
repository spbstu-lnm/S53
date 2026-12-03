#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace s53 {

struct SyslogMessage {
    std::uint8_t priority{134};
    std::string timestamp;
    std::string hostname{"vm1"};
    std::string app_name{"s53-sender"};
    std::string proc_id{"-"};
    std::string msg_id;
    std::string structured_data{"-"};
    std::string message;
};

struct UdpDatagram {
    std::uint16_t source_port{};
    std::uint16_t destination_port{};
    std::vector<std::byte> payload;
};

[[nodiscard]] std::string serialize_syslog(const SyslogMessage& message);

[[nodiscard]] std::expected<SyslogMessage, std::string>
parse_syslog(std::string_view text);

[[nodiscard]] std::expected<std::vector<std::byte>, std::string>
serialize_udp(const UdpDatagram& datagram);

[[nodiscard]] std::expected<UdpDatagram, std::string>
parse_udp(std::span<const std::byte> bytes);

[[nodiscard]] std::string base64_encode(std::span<const std::byte> bytes);

[[nodiscard]] std::expected<std::vector<std::byte>, std::string>
base64_decode(std::string_view text);

[[nodiscard]] std::vector<std::byte> to_bytes(std::string_view text);

[[nodiscard]] std::string to_string(std::span<const std::byte> bytes);

} // namespace s53
