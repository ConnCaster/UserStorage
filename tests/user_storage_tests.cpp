#include <gtest/gtest.h>

#include "user_storage/monitor_events.hpp"
#include "user_storage/user_storage.hpp"

// Если у тебя нет monitor_events.cpp с реализацией GetStr(),
// эти заглушки нужны, потому что UsersEvent содержит virtual GetStr().
namespace monitoring {

std::string MonitorEvent::GetStr() const {
  return {};
}

std::string UsersEvent::GetStr() const {
  return {};
}

}  // namespace monitoring

monitoring::UsersEvent MakeUsersEvent(
    monitoring::EventType type,
    std::string name = {},
    std::string old_value = {},
    std::string new_value = {},
    std::string field = "record") {
  monitoring::UsersEvent event;
  event.type = type;
  event.name = std::move(name);
  event.old_value = std::move(old_value);
  event.new_value = std::move(new_value);
  event.field = std::move(field);
  return event;
}

std::string PasswdLine(
    const std::string& username,
    uid_t uid,
    gid_t gid) {
  return username + ":x:" + std::to_string(uid) + ":" +
         std::to_string(gid) + ":" + username + ":/home/" +
         username + ":/bin/bash";
}

TEST(ParseUnsignedLongTest, ParsesValidNumber) {
  auto value = ParseUnsignedLong("12345");

  ASSERT_TRUE(value.has_value());
  EXPECT_EQ(value.value(), 12345UL);
}

TEST(ParseUnsignedLongTest, ParsesZero) {
  auto value = ParseUnsignedLong("0");

  ASSERT_TRUE(value.has_value());
  EXPECT_EQ(value.value(), 0UL);
}

TEST(ParseUnsignedLongTest, RejectsEmptyString) {
  EXPECT_FALSE(ParseUnsignedLong("").has_value());
}

TEST(ParseUnsignedLongTest, RejectsInvalidString) {
  EXPECT_FALSE(ParseUnsignedLong("abc").has_value());
  EXPECT_FALSE(ParseUnsignedLong("12abc").has_value());
  EXPECT_FALSE(ParseUnsignedLong("-1").has_value());
}

TEST(ParsePasswdLineTest, ParsesValidPasswdLine) {
  auto user = ParsePasswdLine("alice:x:1001:1002:Alice:/home/alice:/bin/bash");

  ASSERT_TRUE(user.has_value());
  EXPECT_EQ(user->username_, "alice");
  EXPECT_EQ(user->uid_, static_cast<uid_t>(1001));
  EXPECT_EQ(user->gid_, static_cast<gid_t>(1002));
  EXPECT_FALSE(user->is_locked_.has_value());
}

TEST(ParsePasswdLineTest, RejectsInvalidFieldCount) {
  EXPECT_FALSE(ParsePasswdLine("alice:x:1001").has_value());
  EXPECT_FALSE(ParsePasswdLine("alice:x:1001:1002:Alice:/home/alice:/bin/bash:extra").has_value());
}

TEST(ParsePasswdLineTest, RejectsInvalidUidOrGid) {
  EXPECT_FALSE(ParsePasswdLine("alice:x:not_uid:1002:Alice:/home/alice:/bin/bash").has_value());
  EXPECT_FALSE(ParsePasswdLine("alice:x:1001:not_gid:Alice:/home/alice:/bin/bash").has_value());
}

TEST(ParseShadowLineTest, ParsesLockedUserWithExclamationMark) {
  auto shadow_user = ParseShadowLine("alice:!$y$j9T$hash:19000:0:99999:7:::");

  ASSERT_TRUE(shadow_user.has_value());
  EXPECT_EQ(shadow_user->username_, "alice");
  EXPECT_TRUE(shadow_user->is_locked_);
}

TEST(ParseShadowLineTest, ParsesLockedUserWithStar) {
  auto shadow_user = ParseShadowLine("alice:*:19000:0:99999:7:::");

  ASSERT_TRUE(shadow_user.has_value());
  EXPECT_EQ(shadow_user->username_, "alice");
  EXPECT_TRUE(shadow_user->is_locked_);
}

TEST(ParseShadowLineTest, ParsesUnlockedUser) {
  auto shadow_user = ParseShadowLine("alice:$y$j9T$hash:19000:0:99999:7:::");

  ASSERT_TRUE(shadow_user.has_value());
  EXPECT_EQ(shadow_user->username_, "alice");
  EXPECT_FALSE(shadow_user->is_locked_);
}

TEST(ParseShadowLineTest, RejectsInvalidShadowLine) {
  EXPECT_FALSE(ParseShadowLine("alice").has_value());
}

TEST(UserStorageTest, InitiallyReturnsNulloptForUnknownUid) {
  UserStorage storage;

  EXPECT_FALSE(storage.Get(1001).has_value());
}

TEST(UserStorageTest, CreateUserThenGetByUid) {
  UserStorage storage;

  auto event = MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "alice",
      "",
      PasswdLine("alice", 1001, 1002));

  storage.Update(event);

  auto user = storage.Get(1001);

  ASSERT_TRUE(user.has_value());
  EXPECT_EQ(user->username_, "alice");
  EXPECT_EQ(user->uid_, static_cast<uid_t>(1001));
  EXPECT_EQ(user->gid_, static_cast<gid_t>(1002));
  EXPECT_FALSE(user->is_locked_.has_value());
}

TEST(UserStorageTest, InvalidCreateEventDoesNotAddUser) {
  UserStorage storage;

  auto event = MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "alice",
      "",
      "invalid-passwd-line");

  storage.Update(event);

  EXPECT_FALSE(storage.Get(1001).has_value());
  EXPECT_TRUE(storage.GetList().empty());
}

TEST(UserStorageTest, RemoveUser) {
  UserStorage storage;

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "alice",
      "",
      PasswdLine("alice", 1001, 1002)));

  ASSERT_TRUE(storage.Get(1001).has_value());

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountRemove,
      "alice",
      PasswdLine("alice", 1001, 1002),
      ""));

  EXPECT_FALSE(storage.Get(1001).has_value());
}

TEST(UserStorageTest, BlockUserByUsername) {
  UserStorage storage;

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "alice",
      "",
      PasswdLine("alice", 1001, 1002)));

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountBlock,
      "alice"));

  auto user = storage.Get(1001);

  ASSERT_TRUE(user.has_value());
  ASSERT_TRUE(user->is_locked_.has_value());
  EXPECT_TRUE(user->is_locked_.value());
}

TEST(UserStorageTest, UnblockUserByUsername) {
  UserStorage storage;

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "alice",
      "",
      PasswdLine("alice", 1001, 1002)));

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountBlock,
      "alice"));

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountUnblock,
      "alice"));

  auto user = storage.Get(1001);

  ASSERT_TRUE(user.has_value());
  ASSERT_TRUE(user->is_locked_.has_value());
  EXPECT_FALSE(user->is_locked_.value());
}

TEST(UserStorageTest, PasswordChangeLocksUserWhenNewPasswordStartsWithExclamationMark) {
  UserStorage storage;

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "alice",
      "",
      PasswdLine("alice", 1001, 1002)));

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersPasswordChange,
      "alice",
      "old_hash",
      "!new_hash",
      "password"));

  auto user = storage.Get(1001);

  ASSERT_TRUE(user.has_value());
  ASSERT_TRUE(user->is_locked_.has_value());
  EXPECT_TRUE(user->is_locked_.value());
}

TEST(UserStorageTest, PasswordChangeLocksUserWhenNewPasswordStartsWithStar) {
  UserStorage storage;

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "alice",
      "",
      PasswdLine("alice", 1001, 1002)));

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersPasswordChange,
      "alice",
      "old_hash",
      "*",
      "password"));

  auto user = storage.Get(1001);

  ASSERT_TRUE(user.has_value());
  ASSERT_TRUE(user->is_locked_.has_value());
  EXPECT_TRUE(user->is_locked_.value());
}

TEST(UserStorageTest, PasswordChangeUnlocksUserWhenNewPasswordDoesNotStartWithLockMarker) {
  UserStorage storage;

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "alice",
      "",
      PasswdLine("alice", 1001, 1002)));

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountBlock,
      "alice"));

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersPasswordChange,
      "alice",
      "!old_hash",
      "new_hash",
      "password"));

  auto user = storage.Get(1001);

  ASSERT_TRUE(user.has_value());
  ASSERT_TRUE(user->is_locked_.has_value());
  EXPECT_FALSE(user->is_locked_.value());
}

TEST(UserStorageTest, EmptyPasswordChangeDoesNotChangeUser) {
  UserStorage storage;

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "alice",
      "",
      PasswdLine("alice", 1001, 1002)));

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountBlock,
      "alice"));

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersPasswordChange,
      "alice",
      "!old_hash",
      "",
      "password"));

  auto user = storage.Get(1001);

  ASSERT_TRUE(user.has_value());
  ASSERT_TRUE(user->is_locked_.has_value());
  EXPECT_TRUE(user->is_locked_.value());
}

TEST(UserStorageTest, GetListReturnsUsersSortedByUid) {
  UserStorage storage;

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "charlie",
      "",
      PasswdLine("charlie", 1003, 1003)));

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "alice",
      "",
      PasswdLine("alice", 1001, 1001)));

  storage.Update(MakeUsersEvent(
      monitoring::EventType::UsersAccountCreate,
      "bob",
      "",
      PasswdLine("bob", 1002, 1002)));

  auto users = storage.GetList();

  ASSERT_EQ(users.size(), 3U);
  EXPECT_EQ(users[0].uid_, static_cast<uid_t>(1001));
  EXPECT_EQ(users[1].uid_, static_cast<uid_t>(1002));
  EXPECT_EQ(users[2].uid_, static_cast<uid_t>(1003));

  EXPECT_EQ(users[0].username_, "alice");
  EXPECT_EQ(users[1].username_, "bob");
  EXPECT_EQ(users[2].username_, "charlie");
}

TEST(UserStorageTest, IgnoresEventsFromNonUsersSource) {
  UserStorage storage;

  monitoring::UsersEvent event;
  event.src_type = monitoring::SourceType::Process;
  event.type = monitoring::EventType::UsersAccountCreate;
  event.name = "alice";
  event.new_value = PasswdLine("alice", 1001, 1002);

  storage.Update(event);

  EXPECT_FALSE(storage.Get(1001).has_value());
  EXPECT_TRUE(storage.GetList().empty());
}