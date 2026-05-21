#include "user_storage/user_storage.hpp"

#include <algorithm>
#include <mutex>

void UserStorage::Init() {
  PasswdParser passwd_parser;
  ShadowParser shadow_parser;

  UsersMap parsed_users = passwd_parser.Parse();
  ShadowUserMap shadow_users = shadow_parser.Parse();

  for (auto& [uid, user] : parsed_users) {
    auto it = shadow_users.find(user.username_);
    if (it != shadow_users.end()) {
      user.is_locked_ = it->second.is_locked_;
    }
  }

  {
    std::unique_lock lock(mutex_);
    users_ = std::move(parsed_users);
  }
}

void UserStorage::Update(const monitoring::UsersEvent& user_event) {
  if (user_event.src_type != monitoring::SourceType::Users) {
    return;
  }
  switch (user_event.type) {
    case monitoring::EventType::UsersAccountCreate: {
      auto user = ParsePasswdLine(user_event.new_value);
      if (user.has_value()) {
        std::unique_lock lock(mutex_);
        users_[user.value().uid_] = user.value();
      }
      break;
    }
    case monitoring::EventType::UsersAccountRemove: {
      auto user = ParsePasswdLine(user_event.old_value);
      if (user.has_value()) {
        std::unique_lock lock(mutex_);
        users_.erase(user.value().uid_);
      }
      break;
    }
    case monitoring::EventType::UsersAccountBlock: {
      std::unique_lock lock(mutex_);
      auto it = std::find_if(users_.begin(), users_.end(),
                             [&username = user_event.name](const auto& pair) {
                               return pair.second.username_ == username;
                             });
      if (it != users_.end()) {
        it->second.is_locked_ = true;
      }
      break;
    }
    case monitoring::EventType::UsersAccountUnblock: {
      std::unique_lock lock(mutex_);
      auto it = std::find_if(users_.begin(), users_.end(),
                             [&username = user_event.name](const auto& pair) {
                               return pair.second.username_ == username;
                             });
      if (it != users_.end()) {
        it->second.is_locked_ = false;
      }
      break;
    }
    case monitoring::EventType::UsersPasswordChange: {
      // Бывает, что разблокировка определяется как просто смена пароля,
      // потому что явно не разблокируют, а меняют пароль заблокированному
      // пользователю на новый - без блокировки
      const std::string& new_password = user_event.new_value;

      if (new_password.empty()) {
        break;
      }

      auto IsLockedPassword = [](const std::string& password) {
        return !password.empty() &&
               (password.front() == '!' || password.front() == '*');
      };

      std::unique_lock lock(mutex_);
      auto it = std::find_if(users_.begin(), users_.end(),
                             [&username = user_event.name](const auto& pair) {
                               return pair.second.username_ == username;
                             });

      if (it != users_.end()) {
        it->second.is_locked_ = IsLockedPassword(new_password);
      }

      break;
    }
    default: {
      break;
    }
  }
}

std::optional<User> UserStorage::Get(uid_t uid) const {
  {
    std::shared_lock lock(mutex_);
    auto it = users_.find(uid);
    if (it != users_.end()) {
      return it->second;
    }
  }
  return std::nullopt;
}

UsersList UserStorage::GetList() const {
  UsersList users;
  {
    std::shared_lock lock(mutex_);
    users.reserve(users_.size());
    std::transform(users_.begin(), users_.end(), std::back_inserter(users),
                   [](const auto& kv) { return kv.second; });
  }

  std::sort(users.begin(), users.end(),
            [](const auto& l_user, const auto& r_user) {
              return l_user.uid_ < r_user.uid_;
            });
  return users;
}
