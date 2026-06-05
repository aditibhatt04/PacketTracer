cmake_minimum_required(VERSION 3.10)
project(PacketAnalyzer)

set(CMAKE_CXX_STANDARD 17)

include_directories("C:/npcap-sdk/Include")
link_directories("C:/npcap-sdk/Lib/x64")

add_executable(PacketAnalyzer main.cpp)

target_link_libraries(PacketAnalyzer wpcap Packet ws2_32)
