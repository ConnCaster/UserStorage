#ifndef USERSTORAGE_USER_HPP
#define USERSTORAGE_USER_HPP

#include <unordered_map>
#include <vector>

struct User {
  uid_t uid_{};
  gid_t gid_{};
  std::string username_{};
  std::optional<bool> is_locked_{std::nullopt};

  std::string GetString() const {
    std::ostringstream out;

    out << "uid=" << uid_ << "\t\tgid=" << gid_ << "\t\tusername=" << username_
        << "\t\tis_locked=";

    if (is_locked_.has_value()) {
      out << std::boolalpha << is_locked_.value();
    } else {
      out << "unknown";
    }
    return out.str();
  }
};

using UsersList = std::vector<User>;
using UsersMap = std::unordered_map<uid_t, User>;

#endif  // USERSTORAGE_USER_HPP
