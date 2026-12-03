#include "common/protocol.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <sstream>

namespace s53 {
namespace {

constexpr std::string_view base64_alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

[[nodiscard]] std::uint16_t read_u16_be(
    const std::span<const std::byte> bytes,
    const std::size_t offset)
{
    const auto high = std::to_integer<std::uint16_t>(bytes[offset]);
    const auto low = std::to_integer<std::uint16_t>(bytes[offset + 1]);
    return static_cast<std::uint16_t>((high << 8U) | low);
}

void append_u16_be(std::vector<std::byte>& bytes, const std::uint16_t value)
{
    bytes.push_back(static_cast<std::byte>((value >> 8U) & 0xffU));
    bytes.push_back(static_cast<std::byte>(value & 0xffU));
}

[[nodiscard]] int base64_value(const char ch)
{
    const auto position = base64_alphabet.find(ch);
    if (position == std::string_view::npos) {
        return -1;
    }
    return static_cast<int>(position);
}

[[nodiscard]] std::expected<std::string_view, std::string>
read_field(std::string_view& input)
{
    const auto separator = input.find(' ');
    if (separator == std::string_view::npos) {
        return std::unexpected("Syslog header has too few fields");
    }

    const auto field = input.substr(0, separator);
    input.remove_prefix(separator + 1);
    return field;
}

} // namespace

std::string serialize_syslog(const SyslogMessage& message)
{
    std::ostringstream output;
    output << '<' << static_cast<unsigned int>(message.priority)
           << ">1 " << message.timestamp
           << ' ' << message.hostname
           << ' ' << message.app_name
           << ' ' << message.proc_id
           << ' ' << message.msg_id
           << ' ' << message.structured_data
           << ' ' << message.message;
    return output.str();
}

std::expected<SyslogMessage, std::string>
parse_syslog(std::string_view text)
{
    if (text.empty() || text.front() != '<') {
        return std::unexpected("Syslog message must start with PRI");
    }

    const auto pri_end = text.find('>');
    if (pri_end == std::string_view::npos) {
        return std::unexpected("Syslog PRI is not terminated");
    }

    unsigned int priority = 0;
    const auto pri_text = text.substr(1, pri_end - 1);
    const auto [pri_ptr, pri_error] = std::from_chars(
        pri_text.data(), pri_text.data() + pri_text.size(), priority);

    if (pri_error != std::errc{} ||
        pri_ptr != pri_text.data() + pri_text.size() ||
        priority > 191U) {
        return std::unexpected("Invalid Syslog PRI");
    }

    text.remove_prefix(pri_end + 1);

    const auto version = read_field(text);
    if (!version || *version != "1") {
        return std::unexpected("Unsupported Syslog version");
    }

    const auto timestamp = read_field(text);
    const auto hostname = read_field(text);
    const auto app_name = read_field(text);
    const auto proc_id = read_field(text);
    const auto msg_id = read_field(text);
    const auto structured_data = read_field(text);

    if (!timestamp || !hostname || !app_name || !proc_id ||
        !msg_id || !structured_data) {
        return std::unexpected("Incomplete Syslog header");
    }

    SyslogMessage result;
    result.priority = static_cast<std::uint8_t>(priority);
    result.timestamp = *timestamp;
    result.hostname = *hostname;
    result.app_name = *app_name;
    result.proc_id = *proc_id;
    result.msg_id = *msg_id;
    result.structured_data = *structured_data;
    result.message = text;
    return result;
}

std::expected<std::vector<std::byte>, std::string>
serialize_udp(const UdpDatagram& datagram)
{
    constexpr std::size_t udp_header_size = 8;
    constexpr std::size_t max_udp_size =
        static_cast<std::size_t>(std::numeric_limits<std::uint16_t>::max());

    const auto total_size = udp_header_size + datagram.payload.size();
    if (total_size > max_udp_size) {
        return std::unexpected("UDP datagram exceeds the 16-bit length limit");
    }

    std::vector<std::byte> result;
    result.reserve(total_size);

    append_u16_be(result, datagram.source_port);
    append_u16_be(result, datagram.destination_port);
    append_u16_be(result, static_cast<std::uint16_t>(total_size));
    append_u16_be(result, 0); // Zero checksum is allowed for UDP over IPv4.
    result.insert(result.end(), datagram.payload.begin(), datagram.payload.end());

    return result;
}

std::expected<UdpDatagram, std::string>
parse_udp(const std::span<const std::byte> bytes)
{
    constexpr std::size_t udp_header_size = 8;

    if (bytes.size() < udp_header_size) {
        return std::unexpected("UDP datagram is shorter than its header");
    }

    const auto declared_length = read_u16_be(bytes, 4);
    if (declared_length != bytes.size()) {
        return std::unexpected("UDP length does not match attachment size");
    }

    UdpDatagram result;
    result.source_port = read_u16_be(bytes, 0);
    result.destination_port = read_u16_be(bytes, 2);
    result.payload.assign(bytes.begin() + static_cast<std::ptrdiff_t>(udp_header_size),
                          bytes.end());
    return result;
}

std::string base64_encode(const std::span<const std::byte> bytes)
{
    std::string result;
    result.reserve(((bytes.size() + 2U) / 3U) * 4U);

    for (std::size_t i = 0; i < bytes.size(); i += 3U) {
        const auto first = std::to_integer<unsigned int>(bytes[i]);
        const auto second = i + 1U < bytes.size()
            ? std::to_integer<unsigned int>(bytes[i + 1U]) : 0U;
        const auto third = i + 2U < bytes.size()
            ? std::to_integer<unsigned int>(bytes[i + 2U]) : 0U;

        const auto block = (first << 16U) | (second << 8U) | third;

        result.push_back(base64_alphabet[(block >> 18U) & 0x3fU]);
        result.push_back(base64_alphabet[(block >> 12U) & 0x3fU]);
        result.push_back(i + 1U < bytes.size()
            ? base64_alphabet[(block >> 6U) & 0x3fU] : '=');
        result.push_back(i + 2U < bytes.size()
            ? base64_alphabet[block & 0x3fU] : '=');
    }

    return result;
}

std::expected<std::vector<std::byte>, std::string>
base64_decode(std::string_view text)
{
    std::string compact;
    compact.reserve(text.size());

    for (const char ch : text) {
        if (ch == ' ' || ch == '\r' || ch == '\n' || ch == '\t') {
            continue;
        }
        compact.push_back(ch);
    }

    if (compact.size() % 4U != 0U) {
        return std::unexpected("Base64 length must be a multiple of four");
    }

    std::vector<std::byte> result;
    result.reserve((compact.size() / 4U) * 3U);

    for (std::size_t i = 0; i < compact.size(); i += 4U) {
        const bool third_is_padding = compact[i + 2U] == '=';
        const bool fourth_is_padding = compact[i + 3U] == '=';

        if (compact[i] == '=' || compact[i + 1U] == '=' ||
            (third_is_padding && !fourth_is_padding) ||
            ((third_is_padding || fourth_is_padding) &&
             i + 4U != compact.size())) {
            return std::unexpected("Invalid Base64 padding");
        }

        const int a = base64_value(compact[i]);
        const int b = base64_value(compact[i + 1U]);
        const int c = third_is_padding ? 0 : base64_value(compact[i + 2U]);
        const int d = fourth_is_padding ? 0 : base64_value(compact[i + 3U]);

        if (a < 0 || b < 0 || c < 0 || d < 0) {
            return std::unexpected("Invalid Base64 character");
        }

        const auto block =
            (static_cast<unsigned int>(a) << 18U) |
            (static_cast<unsigned int>(b) << 12U) |
            (static_cast<unsigned int>(c) << 6U) |
            static_cast<unsigned int>(d);

        result.push_back(static_cast<std::byte>((block >> 16U) & 0xffU));
        if (!third_is_padding) {
            result.push_back(static_cast<std::byte>((block >> 8U) & 0xffU));
        }
        if (!fourth_is_padding) {
            result.push_back(static_cast<std::byte>(block & 0xffU));
        }
    }

    return result;
}

std::vector<std::byte> to_bytes(const std::string_view text)
{
    std::vector<std::byte> result;
    result.reserve(text.size());

    for (const unsigned char ch : text) {
        result.push_back(static_cast<std::byte>(ch));
    }

    return result;
}

std::string to_string(const std::span<const std::byte> bytes)
{
    std::string result;
    result.reserve(bytes.size());

    for (const std::byte value : bytes) {
        result.push_back(static_cast<char>(std::to_integer<unsigned char>(value)));
    }

    return result;
}

} // namespace s53
