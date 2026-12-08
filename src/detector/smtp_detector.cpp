#include "detector/smtp_detector.hpp"

#include "common/protocol.hpp"
#include "receiver/message_parser.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace s53 {
namespace {

constexpr std::size_t max_smtp_buffer = 4U * 1024U * 1024U;
constexpr std::size_t max_pending_tcp_bytes = 1024U * 1024U;

[[nodiscard]] std::uint16_t read_u16_be(std::span<const std::byte> bytes, std::size_t offset)
{
    const auto high = std::to_integer<std::uint16_t>(bytes[offset]);
    const auto low = std::to_integer<std::uint16_t>(bytes[offset + 1U]);
    return static_cast<std::uint16_t>((high << 8U) | low);
}

[[nodiscard]] std::uint32_t read_u32_be(std::span<const std::byte> bytes, std::size_t offset)
{
    return (static_cast<std::uint32_t>(std::to_integer<unsigned int>(bytes[offset])) << 24U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned int>(bytes[offset + 1U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned int>(bytes[offset + 2U])) << 8U) |
           static_cast<std::uint32_t>(std::to_integer<unsigned int>(bytes[offset + 3U]));
}

[[nodiscard]] std::string lower_ascii(std::string_view value)
{
    std::string result(value);
    for (char& ch : result)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return result;
}

[[nodiscard]] std::string trim_ascii(std::string_view value)
{
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t' ||
                              value.front() == '\r' || value.front() == '\n'))
        value.remove_prefix(1U);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t' ||
                              value.back() == '\r' || value.back() == '\n'))
        value.remove_suffix(1U);
    return std::string(value);
}

[[nodiscard]] std::string parse_mail_from(std::string_view command)
{
    const auto colon = command.find(':');
    if (colon == std::string_view::npos)
        return {};
    auto path = command.substr(colon + 1U);
    const auto left = path.find('<');
    const auto right = left == std::string_view::npos ? std::string_view::npos : path.find('>', left + 1U);
    if (left == std::string_view::npos || right == std::string_view::npos || right <= left + 1U)
        return {};
    return trim_ascii(path.substr(left + 1U, right - left - 1U));
}

[[nodiscard]] std::string dot_unstuff(std::string_view message)
{
    std::string result;
    result.reserve(message.size());
    bool line_start = true;
    for (std::size_t i = 0; i < message.size(); ++i) {
        const char ch = message[i];
        if (line_start && ch == '.' && i + 1U < message.size() && message[i + 1U] == '.')
            continue;
        result.push_back(ch);
        line_start = ch == '\n';
    }
    return result;
}

struct TcpPacketView {
    std::uint32_t source_ip{};
    std::uint32_t destination_ip{};
    std::uint16_t source_port{};
    std::uint16_t destination_port{};
    std::uint32_t sequence{};
    bool syn{};
    bool fin{};
    bool rst{};
    std::string_view payload;
};

[[nodiscard]] std::optional<TcpPacketView>
parse_ethernet_ipv4_tcp(std::span<const std::byte> frame)
{
    if (frame.size() < 14U)
        return std::nullopt;

    std::size_t offset = 14U;
    std::uint16_t ether_type = read_u16_be(frame, 12U);
    while (ether_type == 0x8100U || ether_type == 0x88a8U || ether_type == 0x9100U) {
        if (frame.size() < offset + 4U)
            return std::nullopt;
        ether_type = read_u16_be(frame, offset + 2U);
        offset += 4U;
    }
    if (ether_type != 0x0800U || frame.size() < offset + 20U)
        return std::nullopt;

    const auto ip = frame.subspan(offset);
    const auto version_ihl = std::to_integer<unsigned int>(ip[0]);
    if ((version_ihl >> 4U) != 4U)
        return std::nullopt;
    const auto ip_header_size = static_cast<std::size_t>(version_ihl & 0x0fU) * 4U;
    if (ip_header_size < 20U || ip.size() < ip_header_size)
        return std::nullopt;

    const auto total_length = read_u16_be(ip, 2U);
    if (total_length < ip_header_size + 20U || ip.size() < total_length)
        return std::nullopt;
    if (std::to_integer<unsigned int>(ip[9]) != 6U)
        return std::nullopt;

    const auto fragment = read_u16_be(ip, 6U);
    if ((fragment & 0x3fffU) != 0U)
        return std::nullopt;

    const auto tcp = ip.subspan(ip_header_size, total_length - ip_header_size);
    const auto tcp_header_size = static_cast<std::size_t>(std::to_integer<unsigned int>(tcp[12]) >> 4U) * 4U;
    if (tcp_header_size < 20U || tcp.size() < tcp_header_size)
        return std::nullopt;

    const auto payload = tcp.subspan(tcp_header_size);
    const auto flags = std::to_integer<unsigned int>(tcp[13]);
    return TcpPacketView{
        .source_ip = read_u32_be(ip, 12U),
        .destination_ip = read_u32_be(ip, 16U),
        .source_port = read_u16_be(tcp, 0U),
        .destination_port = read_u16_be(tcp, 2U),
        .sequence = read_u32_be(tcp, 4U),
        .syn = (flags & 0x02U) != 0U,
        .fin = (flags & 0x01U) != 0U,
        .rst = (flags & 0x04U) != 0U,
        .payload = std::string_view(reinterpret_cast<const char*>(payload.data()), payload.size())
    };
}

} // namespace

SmtpConversation::SmtpConversation(std::string server_ip, std::uint16_t expected_udp_port)
    : server_ip_(std::move(server_ip)), expected_udp_port_(expected_udp_port)
{
}

void SmtpConversation::feed_client(std::string_view bytes)
{
    if (client_buffer_.size() + data_buffer_.size() + bytes.size() > max_smtp_buffer)
        throw std::runtime_error("SMTP client stream exceeded the 4 MiB safety limit");
    client_buffer_.append(bytes);
    process_client_buffer();
}

void SmtpConversation::feed_server(std::string_view bytes)
{
    if (server_buffer_.size() + bytes.size() > 65536U)
        throw std::runtime_error("SMTP server response buffer exceeded the 64 KiB safety limit");
    server_buffer_.append(bytes);
    process_server_buffer();
}

void SmtpConversation::process_client_buffer()
{
    while (true) {
        if (phase_ == Phase::data) {
            constexpr std::string_view terminator = "\r\n.\r\n";
            data_buffer_.append(client_buffer_);
            client_buffer_.clear();

            const auto end = data_buffer_.find(terminator);
            if (end == std::string::npos) {
                if (data_buffer_.size() > max_smtp_buffer)
                    throw std::runtime_error("SMTP DATA body exceeded the 4 MiB safety limit");
                return;
            }

            const auto message = data_buffer_.substr(0, end);
            client_buffer_ = data_buffer_.substr(end + terminator.size());
            pending_mail_ = inspect_message(dot_unstuff(message));
            data_buffer_.clear();
            phase_ = Phase::awaiting_250;
            return;
        }

        if (phase_ == Phase::awaiting_354 || phase_ == Phase::awaiting_250)
            return;

        const auto line_end = client_buffer_.find('\n');
        if (line_end == std::string::npos)
            return;
        auto line = std::string_view(client_buffer_).substr(0, line_end);
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1U);
        const auto command = lower_ascii(line);

        if (command.starts_with("mail from:")) {
            sender_ = parse_mail_from(line);
        } else if (command == "data" || command.starts_with("data ")) {
            phase_ = Phase::awaiting_354;
        }

        client_buffer_.erase(0, line_end + 1U);
    }
}

void SmtpConversation::process_server_buffer()
{
    while (true) {
        const auto line_end = server_buffer_.find('\n');
        if (line_end == std::string::npos)
            return;
        auto line = server_buffer_.substr(0, line_end);
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        server_buffer_.erase(0, line_end + 1U);

        if (line.size() < 3U || !std::isdigit(static_cast<unsigned char>(line[0])) ||
            !std::isdigit(static_cast<unsigned char>(line[1])) ||
            !std::isdigit(static_cast<unsigned char>(line[2])))
            continue;

        const int code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
        const char separator = line.size() >= 4U ? line[3] : ' ';

        if (multiline_response_code_) {
            if (code == *multiline_response_code_ && separator == '-')
                continue;
            const int completed_code = *multiline_response_code_;
            multiline_response_code_.reset();
            handle_response(completed_code);
            if (code == completed_code)
                continue;
        }

        if (separator == '-') {
            multiline_response_code_ = code;
        } else {
            handle_response(code);
        }
    }
}

void SmtpConversation::handle_response(int code)
{
    if (phase_ == Phase::awaiting_354) {
        if (code == 354) {
            phase_ = Phase::data;
            process_client_buffer();
        } else if (code >= 400) {
            results_.push_back(SmtpMailResult{
                .sender = sender_,
                .server_ip = server_ip_,
                .accepted = false,
                .valid_tunnel = false,
                .source_port = 0,
                .destination_port = 0,
                .msg_id = {},
                .error = "SMTP server rejected DATA with code " + std::to_string(code)
            });
            phase_ = Phase::commands;
            data_buffer_.clear();
            process_client_buffer();
        }
        return;
    }

    if (phase_ != Phase::awaiting_250)
        return;

    SmtpMailResult result{
        .sender = sender_,
        .server_ip = server_ip_,
        .accepted = code == 250,
        .valid_tunnel = false,
        .source_port = 0,
        .destination_port = 0,
        .msg_id = {},
        .error = {}
    };

    if (code == 250 && pending_mail_) {
        result.valid_tunnel = pending_mail_->valid;
        result.source_port = pending_mail_->source_port;
        result.destination_port = pending_mail_->destination_port;
        result.msg_id = pending_mail_->msg_id;
        result.error = pending_mail_->error;
    } else if (code == 250) {
        result.error = "SMTP DATA body was not parsed";
    } else {
        result.error = "SMTP server rejected DATA with code " + std::to_string(code);
    }

    results_.push_back(std::move(result));
    pending_mail_.reset();
    phase_ = Phase::commands;
    process_client_buffer();
}

SmtpConversation::PendingMail SmtpConversation::inspect_message(std::string_view message) const
{
    PendingMail result;
    const auto attachment = extract_event_attachment(message);
    if (!attachment) {
        result.error = "event.bin extraction failed: " + attachment.error();
        return result;
    }

    const auto datagram = parse_udp(*attachment);
    if (!datagram) {
        result.error = "invalid UDP datagram: " + datagram.error();
        return result;
    }
    if (datagram->source_port == 0U || datagram->destination_port != expected_udp_port_) {
        result.error = "UDP ports do not match the Syslog tunnel configuration";
        return result;
    }

    const auto syslog_text = to_string(datagram->payload);
    const auto syslog = parse_syslog(syslog_text);
    if (!syslog) {
        result.error = "invalid Syslog RFC 5424 message: " + syslog.error();
        return result;
    }
    if (syslog->msg_id.empty() || syslog->msg_id == "-") {
        result.error = "Syslog MSGID must be present for sequence detection";
        return result;
    }

    result.valid = true;
    result.source_port = datagram->source_port;
    result.destination_port = datagram->destination_port;
    result.msg_id = syslog->msg_id;
    return result;
}

std::vector<SmtpMailResult> SmtpConversation::take_results()
{
    auto result = std::move(results_);
    results_.clear();
    return result;
}

TunnelSequenceDetector::TunnelSequenceDetector(std::string target_server_ip,
                                               std::uint16_t expected_udp_port)
    : target_server_ip_(std::move(target_server_ip)), expected_udp_port_(expected_udp_port)
{
}

std::optional<TunnelAlert> TunnelSequenceDetector::observe(const SmtpMailResult& result)
{
    if (triggered_ || result.server_ip != target_server_ip_)
        return std::nullopt;

    if (!result.accepted || !result.valid_tunnel || result.sender.empty() ||
        result.destination_port != expected_udp_port_) {
        current_sender_.clear();
        recent_.clear();
        return std::nullopt;
    }

    const auto normalized_sender = lower_ascii(result.sender);
    if (!recent_.empty()) {
        const auto& previous = recent_.back();
        const bool same_ports = previous.source_port == result.source_port &&
                                previous.destination_port == result.destination_port;
        const bool unique_id = std::none_of(recent_.begin(), recent_.end(), [&](const auto& item) {
            return item.msg_id == result.msg_id;
        });
        if (normalized_sender != current_sender_ || !same_ports || !unique_id) {
            recent_.clear();
        }
    }

    current_sender_ = normalized_sender;
    recent_.push_back(result);
    while (recent_.size() > 3U)
        recent_.pop_front();

    if (recent_.size() != 3U)
        return std::nullopt;

    triggered_ = true;
    TunnelAlert alert{
        .sender = result.sender,
        .server_ip = result.server_ip,
        .source_port = result.source_port,
        .destination_port = result.destination_port,
        .msg_ids = {}
    };
    for (const auto& mail : recent_)
        alert.msg_ids.push_back(mail.msg_id);
    return alert;
}

std::string TcpStreamReassembler::feed(std::uint32_t sequence,
                                       bool syn,
                                       std::string_view payload)
{
    if (syn) {
        if (!initialized_) {
            initialized_ = true;
            next_sequence_ = sequence + 1U;
        }
        ++sequence;
    }
    if (!initialized_) {
        if (payload.empty())
            return {};
        initialized_ = true;
        next_sequence_ = sequence;
    }
    if (payload.empty())
        return {};

    std::string output;
    const auto distance = std::bit_cast<std::int32_t>(sequence - next_sequence_);
    if (distance < 0) {
        const auto overlap = static_cast<std::uint32_t>(-static_cast<std::int64_t>(distance));
        if (overlap >= payload.size())
            return {};
        payload.remove_prefix(overlap);
        sequence += overlap;
    }

    const auto new_distance = std::bit_cast<std::int32_t>(sequence - next_sequence_);
    if (new_distance > 0) {
        if (pending_bytes_ + payload.size() <= max_pending_tcp_bytes) {
            const auto inserted = pending_.try_emplace(sequence, std::string(payload)).second;
            if (inserted)
                pending_bytes_ += payload.size();
        }
        return {};
    }

    output.append(payload);
    next_sequence_ += static_cast<std::uint32_t>(payload.size());

    while (!pending_.empty()) {
        auto selected = pending_.end();
        std::uint32_t selected_overlap = 0;
        for (auto it = pending_.begin(); it != pending_.end(); ++it) {
            const auto gap = std::bit_cast<std::int32_t>(next_sequence_ - it->first);
            if (gap >= 0 && (selected == pending_.end() || gap <
                std::bit_cast<std::int32_t>(next_sequence_ - selected->first))) {
                selected = it;
                selected_overlap = static_cast<std::uint32_t>(gap);
            }
        }
        if (selected == pending_.end())
            break;

        auto chunk = std::move(selected->second);
        pending_bytes_ -= chunk.size();
        pending_.erase(selected);
        if (selected_overlap >= chunk.size())
            continue;
        chunk.erase(0U, selected_overlap);
        output += chunk;
        next_sequence_ += static_cast<std::uint32_t>(chunk.size());
    }

    return output;
}

struct SmtpPacketAnalyzer::Flow {
    explicit Flow(std::string server_ip, std::uint16_t expected_port)
        : conversation(std::move(server_ip), expected_port)
    {
    }

    TcpStreamReassembler client_stream;
    TcpStreamReassembler server_stream;
    SmtpConversation conversation;
    bool client_fin{};
    bool server_fin{};
};

SmtpPacketAnalyzer::~SmtpPacketAnalyzer() = default;

SmtpPacketAnalyzer::SmtpPacketAnalyzer(std::string target_server_ip,
                                       std::uint16_t expected_udp_port)
    : target_server_ip_(std::move(target_server_ip)),
      expected_udp_port_(expected_udp_port),
      sequence_detector_(target_server_ip_, expected_udp_port_)
{
}

std::size_t SmtpPacketAnalyzer::FlowKeyHash::operator()(const FlowKey& key) const noexcept
{
    std::size_t hash = static_cast<std::size_t>(key.client_ip);
    const auto combine = [&hash](std::uint64_t value) {
        hash ^= static_cast<std::size_t>(value) + 0x9e3779b9U + (hash << 6U) + (hash >> 2U);
    };
    combine(key.server_ip);
    combine(key.client_port);
    combine(key.server_port);
    return hash;
}

void SmtpPacketAnalyzer::consume_ethernet_frame(std::span<const std::byte> frame)
{
    const auto packet = parse_ethernet_ipv4_tcp(frame);
    if (!packet)
        return;

    const bool from_client = packet->destination_port == 25U;
    const bool from_server = packet->source_port == 25U;
    if (!from_client && !from_server)
        return;

    const FlowKey key = from_client
        ? FlowKey{packet->source_ip, packet->destination_ip,
                  packet->source_port, packet->destination_port}
        : FlowKey{packet->destination_ip, packet->source_ip,
                  packet->destination_port, packet->source_port};

    auto iterator = flows_.find(key);
    if (iterator == flows_.end()) {
        auto flow = std::make_unique<Flow>(format_ipv4_address(key.server_ip), expected_udp_port_);
        iterator = flows_.emplace(key, std::move(flow)).first;
    }
    auto& flow = *iterator->second;

    auto& stream = from_client ? flow.client_stream : flow.server_stream;
    auto assembled = stream.feed(packet->sequence, packet->syn, packet->payload);
    if (!assembled.empty()) {
        if (from_client)
            flow.conversation.feed_client(assembled);
        else
            flow.conversation.feed_server(assembled);

        auto completed = flow.conversation.take_results();
        for (auto& result : completed) {
            if (result.server_ip == target_server_ip_) {
                if (auto alert = sequence_detector_.observe(result))
                    alert_ = std::move(alert);
            }
            results_.push_back(std::move(result));
        }
    }

    if (from_client && packet->fin)
        flow.client_fin = true;
    if (from_server && packet->fin)
        flow.server_fin = true;
    if (packet->rst || (flow.client_fin && flow.server_fin))
        flows_.erase(iterator);
}

std::vector<SmtpMailResult> SmtpPacketAnalyzer::take_results()
{
    auto result = std::move(results_);
    results_.clear();
    return result;
}

std::optional<TunnelAlert> SmtpPacketAnalyzer::take_alert()
{
    auto result = std::move(alert_);
    alert_.reset();
    return result;
}

std::optional<std::uint32_t> parse_ipv4_address(std::string_view text)
{
    std::uint32_t result = 0;
    std::size_t position = 0;
    for (int octet = 0; octet < 4; ++octet) {
        const auto end = octet == 3 ? text.size() : text.find('.', position);
        if (end == std::string_view::npos || end == position)
            return std::nullopt;
        unsigned int value = 0;
        const auto [ptr, error] = std::from_chars(text.data() + position, text.data() + end, value);
        if (error != std::errc{} || ptr != text.data() + end || value > 255U)
            return std::nullopt;
        result = (result << 8U) | value;
        position = end + 1U;
    }
    if (position != text.size() + 1U)
        return std::nullopt;
    return result;
}

std::string format_ipv4_address(std::uint32_t address)
{
    return std::to_string((address >> 24U) & 0xffU) + "." +
           std::to_string((address >> 16U) & 0xffU) + "." +
           std::to_string((address >> 8U) & 0xffU) + "." +
           std::to_string(address & 0xffU);
}

} // namespace s53
