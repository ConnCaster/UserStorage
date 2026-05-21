#include "user_storage/shadow_parser.hpp"

#include <fstream>
#include <iostream>
#include <string>
#include <vector>

std::optional<ShadowUser> ParseShadowLine(const std::string& passwd_line) {
  std::stringstream ss(passwd_line);
  std::string token{};
  std::vector<std::string> tokens{};
  while (std::getline(ss, token, ':')) {
    tokens.push_back(token);
  }
  if (tokens.size() < 2) {
    return std::nullopt;
  }

  ShadowUser shadow_user{};
  shadow_user.username_ = tokens[0];

  const std::string& password_field = tokens[1];
  shadow_user.is_locked_ =
      !password_field.empty() &&
      (password_field.front() == '!' || password_field.front() == '*');

  return shadow_user;
}

ShadowUserMap ShadowParser::Parse() const {
  std::ifstream shadow_file(kShadowPath);
  if (!shadow_file.is_open()) {
    std::cerr << "Failed to open /etc/shadow" << std::endl;
    return {};
  }
  ShadowUserMap shadow_users{};
  std::string passwd_line;
  while (std::getline(shadow_file, passwd_line)) {
    if (passwd_line.empty()) {
      continue;
    }
    std::optional<ShadowUser> user = ParseShadowLine(passwd_line);
    if (user.has_value()) {
      shadow_users.emplace(user->username_, user.value());
    }
  }

  return shadow_users;
}