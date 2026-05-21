#ifndef USERSTORAGE_SHADOW_PARSER_HPP
#define USERSTORAGE_SHADOW_PARSER_HPP

#include <filesystem>
#include <optional>
#include <unordered_map>

struct ShadowUser {
  std::string username_{};
  bool is_locked_{false};
};
using ShadowUserMap = std::unordered_map<std::string, ShadowUser>;

std::optional<ShadowUser> ParseShadowLine(const std::string& passwd_line);

class ShadowParser {
public:
  ShadowParser() = default;
  ~ShadowParser() = default;

  ShadowUserMap Parse() const;

private:
  const std::filesystem::path kShadowPath{"/etc/shadow"};
};

#endif  // USERSTORAGE_SHADOW_PARSER_HPP
