#include "common/protocol.hpp"

#include <cassert>
#include <iostream>
#include <string>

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

    const auto syslog_text = serialize_syslog(original);
    const auto parsed_syslog = parse_syslog(syslog_text);
    assert(parsed_syslog);
    assert(parsed_syslog->msg_id == original.msg_id);
    assert(parsed_syslog->message == original.message);

    const UdpDatagram original_udp{
        .source_port = 43000,
        .destination_port = 5514,
        .payload = to_bytes(syslog_text)
    };

    const auto encoded_udp = serialize_udp(original_udp);
    assert(encoded_udp);

    const auto parsed_udp = parse_udp(*encoded_udp);
    assert(parsed_udp);
    assert(parsed_udp->source_port == original_udp.source_port);
    assert(parsed_udp->destination_port == original_udp.destination_port);
    assert(parsed_udp->payload == original_udp.payload);

    const auto base64 = base64_encode(to_bytes("hello"));
    assert(base64 == "aGVsbG8=");

    const auto decoded = base64_decode(base64);
    assert(decoded);
    assert(to_string(*decoded) == "hello");

    auto invalid_udp = *encoded_udp;
    invalid_udp[5] = std::byte{1};
    assert(!parse_udp(invalid_udp));

    assert(!base64_decode("not base64!"));

    std::cout << "Protocol tests passed\n";
    return 0;
}
