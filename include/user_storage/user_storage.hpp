#ifndef USERSTORAGE_USER_STORAGE_HPP
#define USERSTORAGE_USER_STORAGE_HPP


#include <fstream>
#include <iostream>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "monitor_events.hpp"
#include "passwd_parser.hpp"
#include "shadow_parser.hpp"
#include "user.hpp"

class IUserStorage {
 public:
  virtual ~IUserStorage() = default;

  virtual void Init() = 0;
  virtual void Update(const monitoring::UsersEvent& user_event) = 0;
  virtual std::optional<User> Get(uid_t uid) const = 0;
  virtual UsersList GetList() const = 0;
};

class UserStorage : public IUserStorage {
 public:
  UserStorage() = default;
  ~UserStorage() override = default;

  void Init() override;
  void Update(const monitoring::UsersEvent& user_event) override;
  std::optional<User> Get(uid_t uid) const override;
  UsersList GetList() const override;

  void PrintUsers() const {
    auto users = GetList();
    for (const User& user : users) {
      std::cout << user.GetString() << std::endl;
    }
  }

 private:
  UsersMap users_;
  mutable std::shared_mutex mutex_;
};

#endif  // USERSTORAGE_USER_STORAGE_HPP
