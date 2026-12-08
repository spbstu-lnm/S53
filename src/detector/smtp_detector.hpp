#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace s53 {

struct SmtpMailResult {
    std::string sender;
    std::string server_ip;
    bool accepted{};
    bool valid_tunnel{};
    std::uint16_t source_port{};
    std::uint16_t destination_port{};
    std::string msg_id;
    std::string error;
};

class SmtpConversation {
public:
    SmtpConversation(std::string server_ip, std::uint16_t expected_udp_port);

    void feed_client(std::string_view bytes);
    void feed_server(std::string_view bytes);
    [[nodiscard]] std::vector<SmtpMailResult> take_results();

private:
    enum class Phase { commands, awaiting_354, data, awaiting_250 };

    struct PendingMail {
        bool valid{};
        std::uint16_t source_port{};
        std::uint16_t destination_port{};
        std::string msg_id;
        std::string error;
    };

    void process_client_buffer();
    void process_server_buffer();
    void handle_response(int code);
    [[nodiscard]] PendingMail inspect_message(std::string_view message) const;

    std::string server_ip_;
    std::uint16_t expected_udp_port_{};
    Phase phase_{Phase::commands};
    std::string sender_;
    std::string client_buffer_;
    std::string server_buffer_;
    std::string data_buffer_;
    std::optional<int> multiline_response_code_;
    std::optional<PendingMail> pending_mail_;
    std::vector<SmtpMailResult> results_;
};

struct TunnelAlert {
    std::string sender;
    std::string server_ip;
    std::uint16_t source_port{};
    std::uint16_t destination_port{};
    std::vector<std::string> msg_ids;
};

class TunnelSequenceDetector {
public:
    TunnelSequenceDetector(std::string target_server_ip, std::uint16_t expected_udp_port);

    [[nodiscard]] std::optional<TunnelAlert> observe(const SmtpMailResult& result);

private:
    std::string target_server_ip_;
    std::uint16_t expected_udp_port_{};
    std::string current_sender_;
    std::deque<SmtpMailResult> recent_;
    bool triggered_{};
};

class TcpStreamReassembler {
public:
    [[nodiscard]] std::string feed(std::uint32_t sequence,
                                   bool syn,
                                   std::string_view payload);

private:
    bool initialized_{};
    std::uint32_t next_sequence_{};
    std::map<std::uint32_t, std::string> pending_;
    std::size_t pending_bytes_{};
};

class SmtpPacketAnalyzer {
public:
    SmtpPacketAnalyzer(std::string target_server_ip, std::uint16_t expected_udp_port);
    ~SmtpPacketAnalyzer();

    SmtpPacketAnalyzer(const SmtpPacketAnalyzer&) = delete;
    SmtpPacketAnalyzer& operator=(const SmtpPacketAnalyzer&) = delete;

    // Accepts Ethernet II frames containing IPv4/TCP packets.
    void consume_ethernet_frame(std::span<const std::byte> frame);

    [[nodiscard]] std::vector<SmtpMailResult> take_results();
    [[nodiscard]] std::optional<TunnelAlert> take_alert();

private:
    struct FlowKey {
        std::uint32_t client_ip{};
        std::uint32_t server_ip{};
        std::uint16_t client_port{};
        std::uint16_t server_port{};

        friend bool operator==(const FlowKey&, const FlowKey&) = default;
    };

    struct FlowKeyHash {
        [[nodiscard]] std::size_t operator()(const FlowKey& key) const noexcept;
    };

    struct Flow;

    std::string target_server_ip_;
    std::uint16_t expected_udp_port_{};
    TunnelSequenceDetector sequence_detector_;
    std::unordered_map<FlowKey, std::unique_ptr<Flow>, FlowKeyHash> flows_;
    std::vector<SmtpMailResult> results_;
    std::optional<TunnelAlert> alert_;
};

[[nodiscard]] std::optional<std::uint32_t> parse_ipv4_address(std::string_view text);
[[nodiscard]] std::string format_ipv4_address(std::uint32_t address);

} // namespace s53
