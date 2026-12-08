#include "common/protocol.hpp"
#include "receiver/message_parser.hpp"

#include <iostream>
#include <string>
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

    constexpr std::string_view message_id = "d2f2b7b2-5329-4a89-9120-2ca0af7ce4d4";
    const auto summaries = parse_message_summaries(
        R"json([{"id":"d2f2b7b2-5329-4a89-9120-2ca0af7ce4d4","from":"agent@lab.local","to":["collector@lab.local"],"subject":"S53 test","attachmentCount":1,"isUnread":true}])json");
    if (!check(summaries.has_value(), "Parse smtp4dev message summaries")) return 1;
    if (!check(summaries->size() == 1U, "Message summary count")) return 1;
    if (!check(summaries->front().id == message_id, "Message ID")) return 1;
    if (!check(summaries->front().from == "agent@lab.local", "Message sender")) return 1;
    if (!check(!parse_message_summaries("{invalid}"), "Reject non-array JSON")) return 1;

    const SyslogMessage event{
        .priority = 134,
        .timestamp = "2026-12-08T10:00:00Z",
        .hostname = "vm1",
        .app_name = "s53-agent",
        .proc_id = "1001",
        .msg_id = "EVENT01",
        .structured_data = "-",
        .message = "Receiver test"
    };
    const auto syslog_text = serialize_syslog(event);
    const auto datagram = serialize_udp(UdpDatagram{
        .source_port = 43000,
        .destination_port = 5514,
        .payload = to_bytes(syslog_text)
    });
    if (!check(datagram.has_value(), "Serialize test UDP datagram")) return 1;

    const std::string encoded = base64_encode(*datagram);
    const std::string eml =
        "From: <agent@lab.local>\r\n"
        "To: <collector@lab.local>\r\n"
        "Subject: S53 test\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"s53-boundary-test\"\r\n"
        "\r\n"
        "--s53-boundary-test\r\n"
        "Content-Type: text/plain; charset=UTF-8\r\n"
        "Content-Transfer-Encoding: 7bit\r\n\r\n"
        "Test body\r\n"
        "--s53-boundary-test\r\n"
        "Content-Type: application/octet-stream; name=\"event.bin\"\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        "Content-Disposition: attachment; filename=\"event.bin\"\r\n\r\n" +
        encoded + "\r\n"
        "--s53-boundary-test--\r\n";

    const auto extracted = extract_event_attachment(eml);
    if (!check(extracted.has_value(), "Extract and decode MIME attachment")) return 1;
    if (!check(*extracted == *datagram, "Attachment bytes")) return 1;

    const auto parsed_udp = parse_udp(*extracted);
    if (!check(parsed_udp.has_value(), "Parse extracted UDP header")) return 1;
    if (!check(parsed_udp->source_port == 43000U, "Embedded UDP source port")) return 1;
    if (!check(parsed_udp->destination_port == 5514U, "Embedded UDP destination port")) return 1;
    const auto parsed_syslog = parse_syslog(to_string(parsed_udp->payload));
    if (!check(parsed_syslog.has_value(), "Parse extracted Syslog")) return 1;
    if (!check(parsed_syslog->msg_id == "EVENT01", "Extracted Syslog MSGID")) return 1;

    const auto missing = extract_event_attachment(
        "From: <agent@lab.local>\r\nContent-Type: text/plain\r\n\r\nNo attachment\r\n");
    if (!check(!missing, "Reject email without event.bin")) return 1;

    std::cout << "Receiver parser tests passed\n";
    return 0;
}