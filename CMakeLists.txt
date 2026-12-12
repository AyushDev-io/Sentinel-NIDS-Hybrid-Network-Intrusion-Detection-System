cmake_minimum_required(VERSION 3.20)
project(nids_pcap_analyzer VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(pcap_analyzer
    cpp/src/main.cpp
    cpp/src/pcap_reader.cpp
    cpp/src/traffic_analyzer.cpp
)

target_include_directories(pcap_analyzer PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/cpp/include
)

if (MSVC)
    target_compile_options(pcap_analyzer PRIVATE /W4)
else()
    target_compile_options(pcap_analyzer PRIVATE -Wall -Wextra -Wpedantic)
    if (MINGW)
        target_link_options(pcap_analyzer PRIVATE -static)
    endif()
endif()
