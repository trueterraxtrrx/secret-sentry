cmake_minimum_required(VERSION 3.16)
project(secret-sentry CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W4 /EHsc)
else()
    add_compile_options(-Wall -Wextra -O2)
endif()

add_executable(secret-sentry
    src/main.cpp
    src/scanner.cpp
)
target_include_directories(secret-sentry PRIVATE src)

if(UNIX)
    target_link_libraries(secret-sentry stdc++fs)
endif()
