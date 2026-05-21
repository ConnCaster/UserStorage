cmake_minimum_required(VERSION 4.2)
project(UserStorage)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(UserStorage main.cpp src/user_storage.cpp src/passwd_parser.cpp src/shadow_parser.cpp)
target_include_directories(UserStorage PUBLIC include)




include(FetchContent)

FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip
)

FetchContent_MakeAvailable(googletest)

enable_testing()

add_executable(user_storage_tests tests/user_storage_tests.cpp src/user_storage.cpp src/passwd_parser.cpp src/shadow_parser.cpp)
target_include_directories(user_storage_tests PUBLIC include)
target_compile_definitions(user_storage_tests PRIVATE UNIT_TEST)

target_link_libraries(user_storage_tests
        PRIVATE
        GTest::gtest_main)

include(GoogleTest)
gtest_discover_tests(user_storage_tests)