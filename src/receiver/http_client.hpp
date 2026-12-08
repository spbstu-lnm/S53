#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace s53 {

class HttpClient {
public:
    explicit HttpClient(std::string base_url);

    [[nodiscard]] std::string get(std::string_view path) const;

private:
    std::string host_;
    std::uint16_t port_{80};
};

} // namespace s53