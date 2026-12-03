#pragma once
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace s53 {

enum class SendMode { control, tunnel };

struct SmtpSenderConfig {
    std::string server;
    std::uint16_t port{25};
    std::string sender{"agent@lab.local"};
    std::string recipient{"collector@lab.local"};
    std::chrono::milliseconds interval{3000};
};

class SmtpSender {
public:
    explicit SmtpSender(SmtpSenderConfig config);
    void send_series(SendMode mode) const;

private:
    SmtpSenderConfig config_;
};

} // namespace s53
