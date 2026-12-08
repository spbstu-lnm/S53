#include "detector/npcap_capture.hpp"
#include "detector/smtp_detector.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <charconv>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

volatile std::sig_atomic_t stop_requested = 0;

void handle_signal(int)
{
    stop_requested = 1;
}

[[nodiscard]] std::size_t parse_index(std::string_view text)
{
    std::size_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value == 0U)
        throw std::invalid_argument("Adapter index must be a positive integer");
    return value - 1U;
}

[[nodiscard]] std::uint16_t parse_port(std::string_view text)
{
    unsigned int value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() ||
        value == 0U || value > 65535U)
        throw std::invalid_argument("Invalid UDP destination port: " + std::string(text));
    return static_cast<std::uint16_t>(value);
}

void print_usage(std::string_view program)
{
    std::cerr << "Usage:\n  " << program << " --list\n  " << program
              << " <adapter-index> <target-smtp-ip> [syslog-udp-port=5514]\n";
}

void add_outbound_block_rule(std::string_view target_ip)
{
    std::string command =
        "netsh.exe advfirewall firewall add rule name=\"S53 SMTP tunnel block\" "
        "dir=out action=block protocol=TCP remoteip=" + std::string(target_ip) +
        " remoteport=25";

    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    std::vector<char> command_line(command.begin(), command.end());
    command_line.push_back('\0');

    if (!CreateProcessA(nullptr, command_line.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
        throw std::runtime_error(
            "Could not create the Windows Firewall rule. Run PowerShell as Administrator. "
            "Win32 error: " + std::to_string(GetLastError()));
    }

    CloseHandle(process.hThread);
    const DWORD wait_result = WaitForSingleObject(process.hProcess, 15000U);
    if (wait_result != WAIT_OBJECT_0) {
        (void)TerminateProcess(process.hProcess, 1U);
        CloseHandle(process.hProcess);
        throw std::runtime_error("Timed out while creating the Windows Firewall rule");
    }

    DWORD exit_code = 1U;
    if (!GetExitCodeProcess(process.hProcess, &exit_code)) {
        const auto error = GetLastError();
        CloseHandle(process.hProcess);
        throw std::runtime_error("Could not read netsh exit code: " + std::to_string(error));
    }
    CloseHandle(process.hProcess);
    if (exit_code != 0U)
        throw std::runtime_error(
            "netsh could not create the rule. Run the detector from an elevated PowerShell window.");
}

void print_devices(const std::vector<s53::CaptureDevice>& devices)
{
    if (devices.empty()) {
        std::cout << "No Npcap capture devices were found.\n";
        return;
    }
    for (std::size_t index = 0; index < devices.size(); ++index) {
        std::cout << (index + 1U) << ") " << devices[index].description
                  << "\n   " << devices[index].name << '\n';
    }
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        print_usage(argv[0]);
        return 0;
    }
    if (argc != 2 && argc != 3 && argc != 4) {
        print_usage(argv[0]);
        return 2;
    }

    try {
        s53::NpcapCapture capture;
        if (argc == 2 && std::string_view(argv[1]) == "--list") {
            print_devices(capture.list_devices());
            return 0;
        }
        if (argc < 3) {
            print_usage(argv[0]);
            return 2;
        }

        const auto adapter_index = parse_index(argv[1]);
        const auto target_address = s53::parse_ipv4_address(argv[2]);
        if (!target_address)
            throw std::invalid_argument("Target SMTP server must be a valid IPv4 address");
        const std::string target_ip = s53::format_ipv4_address(*target_address);
        const auto syslog_port = argc == 4
            ? parse_port(argv[3])
            : static_cast<std::uint16_t>(5514);

        capture.open(adapter_index, "tcp port 25");
        s53::SmtpPacketAnalyzer analyzer(target_ip, syslog_port);

        std::cout << "S53 SMTP detector started\n"
                  << "Capture filter: tcp port 25\n"
                  << "Target SMTP server: " << target_ip << ":25\n"
                  << "Expected embedded UDP destination port: " << syslog_port << "\n"
                  << "Waiting for SMTP sessions. Press Ctrl+C to stop.\n";

        std::signal(SIGINT, handle_signal);
        std::vector<std::byte> frame;
        while (stop_requested == 0) {
            if (!capture.next_packet(frame))
                continue;

            analyzer.consume_ethernet_frame(frame);
            for (const auto& result : analyzer.take_results()) {
                if (result.server_ip != target_ip) {
                    std::cout << "SMTP DATA accepted by non-target server " << result.server_ip
                              << " from " << (result.sender.empty() ? "(unknown sender)" : result.sender)
                              << "; no tunnel action\n";
                } else if (result.accepted && result.valid_tunnel) {
                    std::cout << "Validated tunnel mail: sender=" << result.sender
                              << ", MSGID=" << result.msg_id
                              << ", UDP=" << result.source_port << "->" << result.destination_port
                              << "\n";
                } else if (result.accepted) {
                    std::cout << "SMTP DATA accepted but attachment is not a valid tunnel: "
                              << result.error << "\n";
                } else {
                    std::cout << "SMTP DATA rejected by " << result.server_ip
                              << ": " << result.error << "\n";
                }
            }

            if (const auto alert = analyzer.take_alert()) {
                std::cout << "\n[S53 DETECTION] Three consecutive SMTP tunnel messages detected\n"
                          << "Sender: " << alert->sender << '\n'
                          << "SMTP server: " << alert->server_ip << ":25\n"
                          << "Embedded UDP ports: " << alert->source_port << " -> "
                          << alert->destination_port << '\n'
                          << "Distinct MSGID values: ";
                for (std::size_t index = 0; index < alert->msg_ids.size(); ++index)
                    std::cout << (index == 0U ? "" : ", ") << alert->msg_ids[index];
                std::cout << '\n'
                          << "Server returned SMTP 250 after DATA of the third message.\n"
                          << "Installing outbound TCP/25 block for " << target_ip << "...\n";
                add_outbound_block_rule(target_ip);
                std::cout << "[S53 FIREWALL] Block rule installed: outbound TCP to "
                          << target_ip << ":25. Other SMTP servers are not blocked.\n\n";
            }
        }

        std::cout << "S53 SMTP detector stopped.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "S53 SMTP detector error: " << error.what() << '\n';
        return 1;
    }
}

#endif // _WIN32
