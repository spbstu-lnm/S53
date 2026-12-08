#include "detector/npcap_capture.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace s53 {
namespace {

struct Pcap;
struct PcapIf {
    PcapIf* next;
    char* name;
    char* description;
    void* addresses;
    unsigned int flags;
};
struct PcapBpfInsn {
    unsigned short code;
    unsigned char jump_true;
    unsigned char jump_false;
    unsigned int value;
};
struct PcapBpfProgram {
    unsigned int length;
    PcapBpfInsn* instructions;
};
struct PcapTimeval {
    long seconds;
    long microseconds;
};
struct PcapPacketHeader {
    PcapTimeval timestamp;
    unsigned int captured_length;
    unsigned int packet_length;
};

constexpr int pcap_error_buffer_size = 256;
constexpr int snapshot_length = 65536;
constexpr int read_timeout_ms = 1000;
constexpr int ethernet_datalink = 1;

using FindAllDevices = int (*)(PcapIf**, char*);
using FreeAllDevices = void (*)(PcapIf*);
using OpenLive = Pcap* (*)(const char*, int, int, int, char*);
using Compile = int (*)(Pcap*, PcapBpfProgram*, const char*, int, unsigned int);
using SetFilter = int (*)(Pcap*, PcapBpfProgram*);
using FreeCode = void (*)(PcapBpfProgram*);
using NextEx = int (*)(Pcap*, PcapPacketHeader**, const unsigned char**);
using GetError = const char* (*)(Pcap*);
using LibVersion = const char* (*)();
using Close = void (*)(Pcap*);
using DataLink = int (*)(Pcap*);

[[nodiscard]] FARPROC require_symbol(HMODULE module, const char* name)
{
    const auto symbol = GetProcAddress(module, name);
    if (symbol == nullptr)
        throw std::runtime_error(std::string("Npcap is missing function ") + name);
    return symbol;
}

} // namespace

struct NpcapCapture::Impl {
    HMODULE library{};
    FindAllDevices find_all_devices{};
    FreeAllDevices free_all_devices{};
    OpenLive open_live{};
    Compile compile{};
    SetFilter set_filter{};
    FreeCode free_code{};
    NextEx next_ex{};
    GetError get_error{};
    LibVersion lib_version{};
    Close close{};
    DataLink data_link{};
    Pcap* handle{};

    Impl()
    {
        // Npcap installs its x64 DLLs in this directory by default.
        (void)SetDllDirectoryW(L"C:\\Windows\\System32\\Npcap");
        library = LoadLibraryW(L"wpcap.dll");
        if (library == nullptr)
            throw std::runtime_error(
                "Could not load wpcap.dll. Install Npcap (with WinPcap API compatibility) first.");

        try {
            find_all_devices = reinterpret_cast<FindAllDevices>(require_symbol(library, "pcap_findalldevs"));
            free_all_devices = reinterpret_cast<FreeAllDevices>(require_symbol(library, "pcap_freealldevs"));
            open_live = reinterpret_cast<OpenLive>(require_symbol(library, "pcap_open_live"));
            compile = reinterpret_cast<Compile>(require_symbol(library, "pcap_compile"));
            set_filter = reinterpret_cast<SetFilter>(require_symbol(library, "pcap_setfilter"));
            free_code = reinterpret_cast<FreeCode>(require_symbol(library, "pcap_freecode"));
            next_ex = reinterpret_cast<NextEx>(require_symbol(library, "pcap_next_ex"));
            get_error = reinterpret_cast<GetError>(require_symbol(library, "pcap_geterr"));
            lib_version = reinterpret_cast<LibVersion>(require_symbol(library, "pcap_lib_version"));
            close = reinterpret_cast<Close>(require_symbol(library, "pcap_close"));
            data_link = reinterpret_cast<DataLink>(require_symbol(library, "pcap_datalink"));

            const char* version = lib_version();
            if (version == nullptr || std::string_view(version).find("Npcap") == std::string_view::npos)
                throw std::runtime_error("Loaded capture library is not Npcap; install Npcap and remove legacy WinPcap if necessary");
        } catch (...) {
            FreeLibrary(library);
            library = nullptr;
            throw;
        }
    }

    ~Impl()
    {
        if (handle != nullptr)
            close(handle);
        if (library != nullptr)
            FreeLibrary(library);
    }
};

NpcapCapture::NpcapCapture() : impl_(std::make_unique<Impl>())
{
}

NpcapCapture::~NpcapCapture() = default;

std::vector<CaptureDevice> NpcapCapture::list_devices() const
{
    std::array<char, pcap_error_buffer_size> error{};
    PcapIf* devices = nullptr;
    if (impl_->find_all_devices(&devices, error.data()) != 0) {
        if (devices != nullptr)
            impl_->free_all_devices(devices);
        throw std::runtime_error(std::string("pcap_findalldevs failed: ") + error.data());
    }

    std::vector<CaptureDevice> result;
    for (auto* device = devices; device != nullptr; device = device->next) {
        result.push_back({
            .name = device->name != nullptr ? device->name : "",
            .description = device->description != nullptr ? device->description : "(no description)"
        });
    }
    impl_->free_all_devices(devices);
    return result;
}

void NpcapCapture::open(std::size_t device_index, std::string_view filter)
{
    if (impl_->handle != nullptr)
        throw std::logic_error("Npcap capture is already open");

    const auto devices = list_devices();
    if (device_index >= devices.size())
        throw std::out_of_range("Capture adapter index is outside the available device list");

    std::array<char, pcap_error_buffer_size> error{};
    impl_->handle = impl_->open_live(devices[device_index].name.c_str(), snapshot_length,
                                     1, read_timeout_ms, error.data());
    if (impl_->handle == nullptr)
        throw std::runtime_error(std::string("pcap_open_live failed: ") + error.data());

    if (impl_->data_link(impl_->handle) != ethernet_datalink) {
        impl_->close(impl_->handle);
        impl_->handle = nullptr;
        throw std::runtime_error("Selected adapter does not provide Ethernet II frames; choose the VM Ethernet adapter");
    }

    PcapBpfProgram program{};
    const std::string filter_text(filter);
    if (impl_->compile(impl_->handle, &program, filter_text.c_str(), 1, 0xffffffffU) != 0) {
        impl_->free_code(&program);
        const auto* error_message = impl_->get_error(impl_->handle);
        const std::string message = error_message != nullptr ? error_message : "unknown Npcap error";
        impl_->close(impl_->handle);
        impl_->handle = nullptr;
        throw std::runtime_error("pcap_compile failed: " + message);
    }

    const int filter_result = impl_->set_filter(impl_->handle, &program);
    impl_->free_code(&program);
    if (filter_result != 0) {
        const auto* error_message = impl_->get_error(impl_->handle);
        const std::string message = error_message != nullptr ? error_message : "unknown Npcap error";
        impl_->close(impl_->handle);
        impl_->handle = nullptr;
        throw std::runtime_error("pcap_setfilter failed: " + message);
    }
}

bool NpcapCapture::next_packet(std::vector<std::byte>& frame)
{
    if (impl_->handle == nullptr)
        throw std::logic_error("Npcap capture is not open");

    PcapPacketHeader* header = nullptr;
    const unsigned char* packet = nullptr;
    const int result = impl_->next_ex(impl_->handle, &header, &packet);
    if (result == 0)
        return false;
    if (result == -2)
        throw std::runtime_error("Npcap capture source ended unexpectedly");
    if (result == -1) {
        const auto* error_message = impl_->get_error(impl_->handle);
        throw std::runtime_error(std::string("Npcap capture failed: ") +
            (error_message != nullptr ? error_message : "unknown Npcap error"));
    }
    if (result != 1 || header == nullptr || packet == nullptr)
        throw std::runtime_error("Npcap returned an invalid packet record");

    frame.resize(header->captured_length);
    if (!frame.empty())
        std::memcpy(frame.data(), packet, frame.size());
    return true;
}

} // namespace s53

#endif // _WIN32
