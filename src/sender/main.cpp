#include "sender/smtp_sender.hpp"

#include <charconv>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace {

[[nodiscard]] std::uint16_t parse_port(std::string_view text)
{
    unsigned int value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() ||
        value == 0U || value > 65535U)
        throw std::invalid_argument("Invalid TCP port: " + std::string(text));
    return static_cast<std::uint16_t>(value);
}

[[nodiscard]] long long parse_interval(std::string_view text)
{
    long long value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value < 0)
        throw std::invalid_argument("Invalid interval: " + std::string(text));
    return value;
}

void print_usage(std::string_view program)
{
    std::cerr << "Usage: " << program
              << " <control|tunnel> [smtp-host] [smtp-port=25] [interval-ms=3000]\n";
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc < 2 || argc > 5) {
        print_usage(argv[0]);
        return 2;
    }

    try {
        const std::string_view mode_text(argv[1]);
        s53::SendMode mode{};
        std::string default_host;

        if (mode_text == "control") {
            mode = s53::SendMode::control;
            default_host = "192.168.122.1";
        } else if (mode_text == "tunnel") {
            mode = s53::SendMode::tunnel;
            default_host = "192.168.122.20";
        } else {
            print_usage(argv[0]);
            return 2;
        }

        s53::SmtpSenderConfig config;
        config.server = argc >= 3 ? argv[2] : default_host;
        if (argc >= 4) config.port = parse_port(argv[3]);
        if (argc >= 5) config.interval = std::chrono::milliseconds(parse_interval(argv[4]));

        std::cout << "Sending "
                  << (mode == s53::SendMode::control ? "control" : "tunnel")
                  << " series to " << config.server << ':' << config.port << '\n';

        s53::SmtpSender sender(std::move(config));
        sender.send_series(mode);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Sender error: " << error.what() << '\n';
        return 1;
    }
}
