#pragma once

#include <cstddef>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

namespace s53 {

struct MessageSummary {
    std::string id;
    std::string from;
};

[[nodiscard]] std::expected<std::vector<MessageSummary>, std::string>
parse_message_summaries(std::string_view json);

[[nodiscard]] std::expected<std::vector<std::byte>, std::string>
extract_event_attachment(std::string_view eml);

} // namespace s53