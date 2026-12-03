#include "common/protocol.hpp"

#include <iostream>
#include <string_view>

namespace {

bool check(bool condition, std::string_view message)
{
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
        return false;
    }
    return true;
}

} // namespace

int main()
{
    using namespace s53;

    const SyslogMessage original{
        .priority = 134,
        .timestamp = "2026-12-03T10:00:00Z",
        .hostname = "vm1",
        .app_name = "s53-agent",
        .proc_id = "1001",
        .msg_id = "EVENT01",
        .structured_data = "-",
        .message = "Test event"
    };

    const auto text = serialize_syslog(original);
    const auto parsed = parse_syslog(text);
    if (!check(parsed.has_value(), "Syslog round trip")) return 1;
    if (!check(parsed->msg_id == original.msg_id, "Syslog MSGID")) return 1;
    if (!check(parsed->message == original.message, "Syslog message")) return 1;

    const UdpDatagram udp{
        .source_port = 43000,
        .destination_port = 5514,
        .payload = to_bytes(text)
    };
    const auto bytes = serialize_udp(udp);
    if (!check(bytes.has_value(), "UDP serialization")) return 1;

    const auto decoded_udp = parse_udp(*bytes);
    if (!check(decoded_udp.has_value(), "UDP parsing")) return 1;
    if (!check(decoded_udp->source_port == udp.source_port, "UDP source port")) return 1;
    if (!check(decoded_udp->destination_port == udp.destination_port, "UDP destination port")) return 1;
    if (!check(decoded_udp->payload == udp.payload, "UDP payload")) return 1;

    auto invalid_udp = *bytes;
    invalid_udp[5] = std::byte{1};
    if (!check(!parse_udp(invalid_udp), "Reject mismatched UDP length")) return 1;

    const auto encoded = base64_encode(to_bytes("hello"));
    if (!check(encoded == "aGVsbG8=", "Base64 encoding")) return 1;
    const auto decoded = base64_decode(encoded);
    if (!check(decoded.has_value(), "Base64 decoding")) return 1;
    if (!check(to_string(*decoded) == "hello", "Base64 round trip")) return 1;
    if (!check(!base64_decode("not base64!"), "Reject malformed Base64")) return 1;

    std::cout << "Protocol tests passed\n";
    return 0;
}
