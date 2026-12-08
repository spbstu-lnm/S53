#include "common/protocol.hpp"
#include "detector/smtp_detector.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

bool check(bool condition, std::string_view description)
{
    if (!condition)
        std::cerr << "FAILED: " << description << '\n';
    return condition;
}

[[nodiscard]] std::string make_email(std::string_view msg_id,
                                     bool tunnel = true,
                                     std::uint16_t source_port = 43000,
                                     std::uint16_t destination_port = 5514,
                                     bool malformed_udp_length = false)
{
    using namespace s53;
    const SyslogMessage message{
        .priority = 134,
        .timestamp = "2026-12-08T12:00:00Z",
        .hostname = "vm1",
        .app_name = "s53-agent",
        .proc_id = "1001",
        .msg_id = std::string(msg_id),
        .structured_data = "-",
        .message = "Test event"
    };
    const auto text = serialize_syslog(message);
    std::vector<std::byte> attachment;
    if (tunnel) {
        const auto datagram = serialize_udp(UdpDatagram{
            .source_port = source_port,
            .destination_port = destination_port,
            .payload = to_bytes(text)
        });
        attachment = *datagram;
        if (malformed_udp_length)
            attachment[5] = static_cast<std::byte>(std::to_integer<unsigned int>(attachment[5]) + 1U);
    } else {
        attachment = to_bytes(text);
    }

    return "From: <agent@lab.local>\r\n"
           "To: <collector@lab.local>\r\n"
           "Subject: S53 test\r\n"
           "MIME-Version: 1.0\r\n"
           "Content-Type: multipart/mixed; boundary=\"s53-test\"\r\n"
           "\r\n"
           "--s53-test\r\n"
           "Content-Type: text/plain; charset=UTF-8\r\n"
           "\r\n"
           "Test message\r\n"
           "--s53-test\r\n"
           "Content-Type: application/octet-stream; name=\"event.bin\"\r\n"
           "Content-Transfer-Encoding: base64\r\n"
           "Content-Disposition: attachment; filename=\"event.bin\"\r\n"
           "\r\n" + base64_encode(attachment) + "\r\n"
           "--s53-test--\r\n";
}

[[nodiscard]] s53::SmtpMailResult parse_smtp_message(std::string_view msg_id,
                                                      std::string_view server = "192.168.122.20",
                                                      bool tunnel = true,
                                                      std::uint16_t source_port = 43000,
                                                      std::uint16_t destination_port = 5514,
                                                      bool malformed_udp_length = false)
{
    s53::SmtpConversation conversation(std::string(server), 5514);
    conversation.feed_client(
        "EHLO s53-test\r\nMAIL FROM:<agent@lab.local>\r\n"
        "RCPT TO:<collector@lab.local>\r\nDATA\r\n");
    conversation.feed_server("354 End data with <CRLF>.<CRLF>\r\n");
    conversation.feed_client(make_email(msg_id, tunnel, source_port, destination_port,
                                        malformed_udp_length) + ".\r\n");
    conversation.feed_server("250 Message accepted\r\n");
    auto results = conversation.take_results();
    if (results.size() != 1U)
        return {};
    return results.front();
}

void append_u16(std::vector<std::byte>& bytes, std::uint16_t value)
{
    bytes.push_back(static_cast<std::byte>((value >> 8U) & 0xffU));
    bytes.push_back(static_cast<std::byte>(value & 0xffU));
}

void append_u32(std::vector<std::byte>& bytes, std::uint32_t value)
{
    bytes.push_back(static_cast<std::byte>((value >> 24U) & 0xffU));
    bytes.push_back(static_cast<std::byte>((value >> 16U) & 0xffU));
    bytes.push_back(static_cast<std::byte>((value >> 8U) & 0xffU));
    bytes.push_back(static_cast<std::byte>(value & 0xffU));
}

[[nodiscard]] std::vector<std::byte> make_ethernet_packet(std::uint32_t source_ip,
                                                           std::uint32_t destination_ip,
                                                           std::uint16_t source_port,
                                                           std::uint16_t destination_port,
                                                           std::uint32_t sequence,
                                                           std::uint8_t flags,
                                                           std::string_view payload = {})
{
    std::vector<std::byte> packet(12U, std::byte{0});
    append_u16(packet, 0x0800U);
    packet.push_back(std::byte{0x45});
    packet.push_back(std::byte{0});
    append_u16(packet, static_cast<std::uint16_t>(40U + payload.size()));
    append_u16(packet, 0);
    append_u16(packet, 0);
    packet.push_back(std::byte{64});
    packet.push_back(std::byte{6});
    append_u16(packet, 0);
    append_u32(packet, source_ip);
    append_u32(packet, destination_ip);
    append_u16(packet, source_port);
    append_u16(packet, destination_port);
    append_u32(packet, sequence);
    append_u32(packet, 0);
    packet.push_back(std::byte{0x50});
    packet.push_back(static_cast<std::byte>(flags));
    append_u16(packet, 65535U);
    append_u16(packet, 0);
    append_u16(packet, 0);
    for (const char ch : payload)
        packet.push_back(static_cast<std::byte>(static_cast<unsigned char>(ch)));
    return packet;
}

bool test_tcp_reassembly()
{
    s53::TcpStreamReassembler stream;
    if (!check(stream.feed(100U, false, "abc") == "abc", "TCP first segment")) return false;
    if (!check(stream.feed(106U, false, "gh").empty(), "TCP out-of-order segment is buffered")) return false;
    if (!check(stream.feed(103U, false, "def") == "defgh", "TCP pending segment is reassembled")) return false;
    if (!check(stream.feed(100U, false, "abc").empty(), "TCP retransmission is ignored")) return false;
    return true;
}

bool test_smtp_requires_data_250()
{
    s53::SmtpConversation conversation("192.168.122.20", 5514);
    conversation.feed_client(
        "MAIL FROM:<agent@lab.local>\r\nRCPT TO:<collector@lab.local>\r\nDATA\r\n");
    conversation.feed_server("354 send it\r\n");
    const auto data_with_split_terminator = make_email("EVENT01") + ".\r";
    conversation.feed_client(data_with_split_terminator);
    if (!check(conversation.take_results().empty(), "Split SMTP DATA terminator waits for the next TCP segment")) return false;
    conversation.feed_client("\n");
    if (!check(conversation.take_results().empty(), "No result before SMTP DATA 250 response")) return false;
    conversation.feed_server("250 accepted\r\n");
    const auto results = conversation.take_results();
    return check(results.size() == 1U && results.front().accepted && results.front().valid_tunnel &&
                 results.front().msg_id == "EVENT01", "Valid mail is reported only after SMTP 250");
}

bool test_control_attachment_rejected()
{
    const auto result = parse_smtp_message("EVENT01", "192.168.122.20", false);
    return check(result.accepted && !result.valid_tunnel,
                 "Control attachment without UDP header is not a tunnel");
}

bool test_udp_length_validation()
{
    const auto result = parse_smtp_message("EVENT01", "192.168.122.20", true,
                                           43000U, 5514U, true);
    return check(result.accepted && !result.valid_tunnel &&
                 result.error.find("UDP length") != std::string::npos,
                 "Mismatched UDP length is rejected");
}

bool test_sequence_detector()
{
    s53::TunnelSequenceDetector detector("192.168.122.20", 5514);
    auto non_target = parse_smtp_message("EVENT00", "192.168.122.1");
    if (!check(!detector.observe(non_target), "Control SMTP server is outside the target sequence")) return false;
    auto first = parse_smtp_message("EVENT01");
    auto second = parse_smtp_message("EVENT02");
    auto third = parse_smtp_message("EVENT03");
    if (!check(!detector.observe(first), "First tunnel mail does not trigger")) return false;
    if (!check(!detector.observe(second), "Second tunnel mail does not trigger")) return false;
    const auto alert = detector.observe(third);
    if (!check(alert.has_value(), "Third consecutive tunnel mail triggers")) return false;
    if (!check(alert->msg_ids == std::vector<std::string>{"EVENT01", "EVENT02", "EVENT03"},
               "Alert contains the three distinct MSGIDs")) return false;

    s53::TunnelSequenceDetector duplicate_detector("192.168.122.20", 5514);
    auto duplicate = parse_smtp_message("EVENT01");
    (void)duplicate_detector.observe(first);
    (void)duplicate_detector.observe(second);
    if (!check(!duplicate_detector.observe(duplicate), "Duplicate MSGID does not trigger")) return false;

    s53::TunnelSequenceDetector port_detector("192.168.122.20", 5514);
    auto different_port = second;
    different_port.source_port = 43001;
    (void)port_detector.observe(first);
    (void)port_detector.observe(different_port);
    if (!check(!port_detector.observe(third), "Different UDP port pair resets the sequence")) return false;

    s53::TunnelSequenceDetector sender_detector("192.168.122.20", 5514);
    auto other_sender = second;
    other_sender.sender = "other@lab.local";
    (void)sender_detector.observe(first);
    (void)sender_detector.observe(other_sender);
    return check(!sender_detector.observe(third), "A different SMTP envelope sender resets the sequence");
}

bool test_packet_analyzer_across_tcp_sessions()
{
    constexpr std::uint32_t client_ip = 0xc0a87a6eU; // 192.168.122.110
    constexpr std::uint32_t server_ip = 0xc0a87a14U; // 192.168.122.20
    s53::SmtpPacketAnalyzer analyzer("192.168.122.20", 5514);

    for (unsigned int index = 0; index < 3U; ++index) {
        const auto client_port = static_cast<std::uint16_t>(52000U + index);
        const auto client_sequence = 1000U + index * 100000U;
        const auto server_sequence = 5000U + index * 100000U;
        const auto commands = std::string(
            "EHLO s53-test\r\nMAIL FROM:<agent@lab.local>\r\n"
            "RCPT TO:<collector@lab.local>\r\nDATA\r\n");
        const auto response_354 = std::string("354 go\r\n");
        const auto data = make_email("EVENT0" + std::to_string(index + 1U)) + ".\r\n";
        const auto response_250 = std::string("250 queued\r\n");

        const auto send = [&](std::uint32_t src_ip, std::uint32_t dst_ip,
                              std::uint16_t src_port, std::uint16_t dst_port,
                              std::uint32_t seq, std::uint8_t flags, std::string_view payload) {
            const auto packet = make_ethernet_packet(src_ip, dst_ip, src_port, dst_port,
                                                     seq, flags, payload);
            analyzer.consume_ethernet_frame(packet);
        };

        send(client_ip, server_ip, client_port, 25U, client_sequence, 0x02U, {});
        send(server_ip, client_ip, 25U, client_port, server_sequence, 0x12U, {});
        send(client_ip, server_ip, client_port, 25U, client_sequence + 1U, 0x18U, commands);
        send(server_ip, client_ip, 25U, client_port, server_sequence + 1U, 0x18U, response_354);
        const auto data_sequence = client_sequence + 1U + static_cast<std::uint32_t>(commands.size());
        const auto split = data.size() - 1U;
        send(client_ip, server_ip, client_port, 25U, data_sequence, 0x18U,
             std::string_view(data).substr(0, split));
        send(client_ip, server_ip, client_port, 25U,
             data_sequence + static_cast<std::uint32_t>(split), 0x18U,
             std::string_view(data).substr(split));
        send(server_ip, client_ip, 25U, client_port,
             server_sequence + 1U + static_cast<std::uint32_t>(response_354.size()),
             0x18U, response_250);

        const auto results = analyzer.take_results();
        if (!check(results.size() == 1U && results.front().valid_tunnel,
                   "Captured SMTP flow produces one validated message")) return false;
        const auto alert = analyzer.take_alert();
        if (index < 2U && !check(!alert, "No alert before three TCP sessions")) return false;
        if (index == 2U && !check(alert.has_value(), "Third distinct TCP session triggers detection")) return false;
    }
    return true;
}

bool test_ipv4_parser()
{
    const auto value = s53::parse_ipv4_address("192.168.122.20");
    if (!check(value.has_value(), "IPv4 address parses")) return false;
    if (!check(s53::format_ipv4_address(*value) == "192.168.122.20", "IPv4 address round trip")) return false;
    return check(!s53::parse_ipv4_address("192.168.122.999"), "Invalid IPv4 address is rejected");
}

} // namespace

int main()
{
    const std::array tests{
        test_tcp_reassembly,
        test_smtp_requires_data_250,
        test_control_attachment_rejected,
        test_udp_length_validation,
        test_sequence_detector,
        test_packet_analyzer_across_tcp_sessions,
        test_ipv4_parser
    };
    for (const auto test : tests) {
        if (!test())
            return 1;
    }
    std::cout << "Detector tests passed\n";
    return 0;
}
