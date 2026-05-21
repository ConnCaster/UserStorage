#ifndef USERSTORAGE_PASSWD_PARSER_HPP
#define USERSTORAGE_PASSWD_PARSER_HPP

#include <filesystem>
#include <optional>

#include "user.hpp"

std::optional<unsigned long> ParseUnsignedLong(const std::string& value);
std::optional<User> ParsePasswdLine(const std::string& passwd_line);

class PasswdParser {
public:
  PasswdParser() = default;
  ~PasswdParser() = default;

  UsersMap Parse() const;

private:
  const std::filesystem::path kPasswdPath{"/etc/passwd"};
};


#endif  // USERSTORAGE_PASSWD_PARSER_HPP
