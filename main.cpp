#include "user_storage/user_storage.hpp"

int main() {
  UserStorage user_storage;
  user_storage.Init();
  user_storage.PrintUsers();
  return 0;
}
