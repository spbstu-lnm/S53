#include "receiver/message_parser.hpp"

#include "common/protocol.hpp"

#include <cctype>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace s53 {
namespace {

class JsonReader {
public:
    explicit JsonReader(std::string_view input) : input_(input) {}

    [[nodiscard]] std::vector<MessageSummary> read_messages()
    {
        skip_space();
        expect('[');
        std::vector<MessageSummary> messages;
        skip_space();
        if (consume(']'))
            return messages;

        while (true) {
            skip_space();
            expect('{');
            MessageSummary message;
            skip_space();
            if (!consume('}')) {
                while (true) {
                    skip_space();
                    const auto key = read_string();
                    skip_space();
                    expect(':');
                    skip_space();
                    if ((key == "id" || key == "Id") && peek() == '"') {
                        message.id = read_string();
                    } else if ((key == "from" || key == "From") && peek() == '"') {
                        message.from = read_string();
                    } else {
                        skip_value();
                    }

                    skip_space();
                    if (consume('}'))
                        break;
                    expect(',');
                }
            }
            if (message.id.empty())
                throw std::runtime_error("Message summary has no id field");
            messages.push_back(std::move(message));

            skip_space();
            if (consume(']'))
                break;
            expect(',');
        }

        skip_space();
        if (position_ != input_.size())
            throw std::runtime_error("Unexpected data after JSON array");
        return messages;
    }

private:
    [[nodiscard]] char peek() const
    {
        return position_ < input_.size() ? input_[position_] : '\0';
    }

    [[nodiscard]] bool consume(char expected)
    {
        if (peek() != expected)
            return false;
        ++position_;
        return true;
    }

    void expect(char expected)
    {
        if (!consume(expected))
            throw std::runtime_error(std::string("Expected '") + expected + "' in JSON");
    }

    void skip_space()
    {
        while (position_ < input_.size() &&
               std::isspace(static_cast<unsigned char>(input_[position_])) != 0)
            ++position_;
    }

    [[nodiscard]] static int hex_value(char ch)
    {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        return -1;
    }

    [[nodiscard]] std::uint16_t read_hex_quad()
    {
        if (input_.size() - position_ < 4U)
            throw std::runtime_error("Incomplete Unicode escape in JSON string");
        std::uint16_t value = 0;
        for (int i = 0; i < 4; ++i) {
            const int digit = hex_value(input_[position_++]);
            if (digit < 0)
                throw std::runtime_error("Invalid Unicode escape in JSON string");
            value = static_cast<std::uint16_t>((value << 4U) | static_cast<unsigned int>(digit));
        }
        return value;
    }

    static void append_utf8(std::string& output, std::uint32_t code_point)
    {
        if (code_point <= 0x7fU) {
            output.push_back(static_cast<char>(code_point));
        } else if (code_point <= 0x7ffU) {
            output.push_back(static_cast<char>(0xc0U | (code_point >> 6U)));
            output.push_back(static_cast<char>(0x80U | (code_point & 0x3fU)));
        } else if (code_point <= 0xffffU) {
            output.push_back(static_cast<char>(0xe0U | (code_point >> 12U)));
            output.push_back(static_cast<char>(0x80U | ((code_point >> 6U) & 0x3fU)));
            output.push_back(static_cast<char>(0x80U | (code_point & 0x3fU)));
        } else {
            output.push_back(static_cast<char>(0xf0U | (code_point >> 18U)));
            output.push_back(static_cast<char>(0x80U | ((code_point >> 12U) & 0x3fU)));
            output.push_back(static_cast<char>(0x80U | ((code_point >> 6U) & 0x3fU)));
            output.push_back(static_cast<char>(0x80U | (code_point & 0x3fU)));
        }
    }

    [[nodiscard]] std::string read_string()
    {
        expect('"');
        std::string result;
        while (position_ < input_.size()) {
            const char ch = input_[position_++];
            if (ch == '"')
                return result;
            if (static_cast<unsigned char>(ch) < 0x20U)
                throw std::runtime_error("Unescaped control character in JSON string");
            if (ch != '\\') {
                result.push_back(ch);
                continue;
            }

            if (position_ >= input_.size())
                throw std::runtime_error("Incomplete escape in JSON string");
            switch (input_[position_++]) {
            case '"': result.push_back('"'); break;
            case '\\': result.push_back('\\'); break;
            case '/': result.push_back('/'); break;
            case 'b': result.push_back('\b'); break;
            case 'f': result.push_back('\f'); break;
            case 'n': result.push_back('\n'); break;
            case 'r': result.push_back('\r'); break;
            case 't': result.push_back('\t'); break;
            case 'u': {
                std::uint32_t code_point = read_hex_quad();
                if (code_point >= 0xd800U && code_point <= 0xdbffU) {
                    if (input_.size() - position_ < 6U || input_[position_] != '\\' ||
                        input_[position_ + 1U] != 'u')
                        throw std::runtime_error("Invalid UTF-16 surrogate pair in JSON string");
                    position_ += 2U;
                    const auto low = read_hex_quad();
                    if (low < 0xdc00U || low > 0xdfffU)
                        throw std::runtime_error("Invalid UTF-16 low surrogate in JSON string");
                    code_point = 0x10000U + ((code_point - 0xd800U) << 10U) +
                                 (static_cast<std::uint32_t>(low) - 0xdc00U);
                } else if (code_point >= 0xdc00U && code_point <= 0xdfffU) {
                    throw std::runtime_error("Unexpected low surrogate in JSON string");
                }
                append_utf8(result, code_point);
                break;
            }
            default:
                throw std::runtime_error("Invalid escape in JSON string");
            }
        }
        throw std::runtime_error("Unterminated JSON string");
    }

    void skip_value()
    {
        skip_space();
        if (peek() == '"') {
            (void)read_string();
            return;
        }
        if (consume('{')) {
            skip_space();
            if (consume('}')) return;
            while (true) {
                skip_space();
                (void)read_string();
                skip_space();
                expect(':');
                skip_value();
                skip_space();
                if (consume('}')) return;
                expect(',');
            }
        }
        if (consume('[')) {
            skip_space();
            if (consume(']')) return;
            while (true) {
                skip_value();
                skip_space();
                if (consume(']')) return;
                expect(',');
            }
        }

        const auto start = position_;
        while (position_ < input_.size() && input_[position_] != ',' &&
               input_[position_] != ']' && input_[position_] != '}' &&
               std::isspace(static_cast<unsigned char>(input_[position_])) == 0)
            ++position_;
        if (position_ == start)
            throw std::runtime_error("Invalid JSON value");
    }

    std::string_view input_;
    std::size_t position_{};
};

[[nodiscard]] std::string_view trim(std::string_view value)
{
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t' ||
                              value.front() == '\r' || value.front() == '\n'))
        value.remove_prefix(1);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t' ||
                              value.back() == '\r' || value.back() == '\n'))
        value.remove_suffix(1);
    return value;
}

[[nodiscard]] std::string lower_ascii(std::string_view value)
{
    std::string result(value);
    for (char& ch : result)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return result;
}

using Headers = std::vector<std::pair<std::string, std::string>>;

[[nodiscard]] Headers parse_headers(std::string_view raw_headers)
{
    Headers headers;
    while (!raw_headers.empty()) {
        const auto line_end = raw_headers.find("\r\n");
        const auto line = raw_headers.substr(0, line_end);
        raw_headers = line_end == std::string_view::npos
            ? std::string_view{}
            : raw_headers.substr(line_end + 2U);

        if (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
            if (!headers.empty()) {
                headers.back().second.push_back(' ');
                headers.back().second.append(trim(line));
            }
            continue;
        }

        const auto separator = line.find(':');
        if (separator == std::string_view::npos)
            continue;
        headers.emplace_back(lower_ascii(trim(line.substr(0, separator))),
                             std::string(trim(line.substr(separator + 1U))));
    }
    return headers;
}

[[nodiscard]] std::string_view header_value(const Headers& headers, std::string_view name)
{
    for (const auto& [key, value] : headers) {
        if (key == name)
            return value;
    }
    return {};
}

[[nodiscard]] std::optional<std::string> header_parameter(std::string_view header,
                                                            std::string_view wanted)
{
    std::size_t position = header.find(';');
    while (position != std::string_view::npos) {
        ++position;
        while (position < header.size() &&
               std::isspace(static_cast<unsigned char>(header[position])) != 0)
            ++position;
        const auto name_start = position;
        while (position < header.size() && header[position] != '=' && header[position] != ';')
            ++position;
        const auto name = trim(header.substr(name_start, position - name_start));
        if (position == header.size())
            break;
        if (header[position] == ';')
            continue;
        ++position;
        while (position < header.size() &&
               std::isspace(static_cast<unsigned char>(header[position])) != 0)
            ++position;

        std::string value;
        if (position < header.size() && header[position] == '"') {
            ++position;
            while (position < header.size()) {
                const char ch = header[position++];
                if (ch == '"')
                    break;
                if (ch == '\\' && position < header.size())
                    value.push_back(header[position++]);
                else
                    value.push_back(ch);
            }
        } else {
            const auto value_start = position;
            while (position < header.size() && header[position] != ';')
                ++position;
            value = std::string(trim(header.substr(value_start, position - value_start)));
        }

        if (lower_ascii(name) == lower_ascii(wanted))
            return value;
        position = header.find(';', position);
    }
    return std::nullopt;
}

[[nodiscard]] std::expected<std::vector<std::byte>, std::string>
extract_event_attachment_impl(std::string_view eml)
{
    const auto header_end = eml.find("\r\n\r\n");
    if (header_end == std::string_view::npos)
        return std::unexpected("Email has no header/body separator");

    const auto headers = parse_headers(eml.substr(0, header_end));
    const auto content_type = header_value(headers, "content-type");
    const auto boundary = header_parameter(content_type, "boundary");
    if (!boundary || boundary->empty())
        return std::unexpected("Email has no MIME multipart boundary");

    const auto body = eml.substr(header_end + 4U);
    const std::string delimiter = "--" + *boundary;
    std::size_t position = body.find(delimiter);
    std::optional<std::vector<std::byte>> attachment;

    while (position != std::string_view::npos) {
        position += delimiter.size();
        if (body.substr(position, 2U) == "--")
            break;
        if (body.substr(position, 2U) != "\r\n")
            return std::unexpected("Malformed MIME boundary line");
        position += 2U;

        const auto part_header_end = body.find("\r\n\r\n", position);
        if (part_header_end == std::string_view::npos)
            return std::unexpected("MIME part has no header/body separator");
        const auto next_boundary = body.find(delimiter, part_header_end + 4U);
        if (next_boundary == std::string_view::npos)
            return std::unexpected("MIME closing boundary is missing");

        const auto part_headers = parse_headers(body.substr(position, part_header_end - position));
        const auto disposition = header_value(part_headers, "content-disposition");
        const auto part_content_type = header_value(part_headers, "content-type");
        auto filename = header_parameter(disposition, "filename");
        if (!filename)
            filename = header_parameter(part_content_type, "name");

        if (filename && lower_ascii(*filename) == "event.bin") {
            if (attachment)
                return std::unexpected("Email contains more than one event.bin attachment");

            const auto transfer_encoding = lower_ascii(trim(header_value(part_headers, "content-transfer-encoding")));
            if (transfer_encoding != "base64")
                return std::unexpected("event.bin is not Base64 encoded");

            auto encoded = body.substr(part_header_end + 4U,
                                       next_boundary - (part_header_end + 4U));
            encoded = trim(encoded);            auto decoded = base64_decode(encoded);
            if (!decoded)
                return std::unexpected("Could not decode event.bin: " + decoded.error());
            attachment = std::move(*decoded);
        }

        position = next_boundary;
    }

    if (!attachment)
        return std::unexpected("Email does not contain event.bin");
    return std::move(*attachment);
}

} // namespace

std::expected<std::vector<MessageSummary>, std::string>
parse_message_summaries(std::string_view json)
{
    try {
        return JsonReader(json).read_messages();
    } catch (const std::exception& error) {
        return std::unexpected(error.what());
    }
}

std::expected<std::vector<std::byte>, std::string>
extract_event_attachment(std::string_view eml)
{
    try {
        return extract_event_attachment_impl(eml);
    } catch (const std::exception& error) {
        return std::unexpected(error.what());
    }
}

} // namespace s53