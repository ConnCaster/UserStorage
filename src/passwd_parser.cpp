#include "user_storage/passwd_parser.hpp"

#include <charconv>
#include <fstream>
#include <iostream>
#include <vector>

std::optional<unsigned long> ParseUnsignedLong(const std::string& value) {
  if (value.empty()) {
    return std::nullopt;
  }

  unsigned long result{};

  auto [ptr, ec] =
      std::from_chars(value.data(), value.data() + value.size(), result);

  if (ec != std::errc{} || ptr != value.data() + value.size()) {
    return std::nullopt;
  }

  return result;
}

std::optional<User> ParsePasswdLine(const std::string& passwd_line) {
  std::stringstream ss(passwd_line);
  std::string token{};
  std::vector<std::string> tokens{};
  while (std::getline(ss, token, ':')) {
    tokens.push_back(token);
  }
  if (tokens.size() != 7) {
    return std::nullopt;
  }

  User user{};
  user.username_ = tokens[0];

  auto uid = ParseUnsignedLong(tokens[2]);
  auto gid = ParseUnsignedLong(tokens[3]);
  if (!uid.has_value() || !gid.has_value()) {
    return std::nullopt;
  }
  user.uid_ = uid.value();
  user.gid_ = gid.value();
  return user;
}


UsersMap PasswdParser::Parse() const {
  std::ifstream passwd_file(kPasswdPath);
  if (!passwd_file.is_open()) {
    std::cerr << "Failed to open /etc/passwd" << std::endl;
    return {};
  }
  UsersMap users{};
  std::string passwd_line;
  while (std::getline(passwd_file, passwd_line)) {
    if (passwd_line.empty()) {
      continue;
    }
    std::optional<User> user = ParsePasswdLine(passwd_line);
    if (user.has_value()) {
      users.emplace(user->uid_, user.value());
    }
  }

  return users;
}
