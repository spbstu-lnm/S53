#pragma once

#ifdef _WIN32

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace s53 {

struct CaptureDevice {
    std::string name;
    std::string description;
};

class NpcapCapture {
public:
    NpcapCapture();
    ~NpcapCapture();

    NpcapCapture(const NpcapCapture&) = delete;
    NpcapCapture& operator=(const NpcapCapture&) = delete;

    [[nodiscard]] std::vector<CaptureDevice> list_devices() const;
    void open(std::size_t device_index, std::string_view filter);
    // Returns true for a captured frame and false for a timeout.
    [[nodiscard]] bool next_packet(std::vector<std::byte>& frame);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace s53

#endif // _WIN32
