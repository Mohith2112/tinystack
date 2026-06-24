cmake_minimum_required(VERSION 3.20)
project(tinystack CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra -O2)
add_executable(tinystack
    main.cpp
    tun.cpp
    icmp.cpp
    tcp.cpp
    tcp_client.cpp
)
target_include_directories(tinystack PRIVATE ${CMAKE_SOURCE_DIR})
