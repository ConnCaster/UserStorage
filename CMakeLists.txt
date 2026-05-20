cmake_minimum_required(VERSION 4.2)
project(UserStorage)

set(CMAKE_CXX_STANDARD 17)

add_executable(UserStorage main.cpp
        monitor_events.hpp)
