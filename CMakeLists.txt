cmake_minimum_required(VERSION 3.21)
project(MW_Lobby_Admin_Roni VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 6.5 REQUIRED COMPONENTS Widgets)
find_path(NPCAP_INCLUDE_DIR NAMES pcap.h REQUIRED)
find_library(NPCAP_LIBRARY NAMES wpcap REQUIRED)
find_library(PACKET_LIBRARY NAMES Packet REQUIRED)

qt_add_executable(MW-Lobby-Admin-Roni
    src/main.cpp
)

target_include_directories(MW-Lobby-Admin-Roni PRIVATE
    "${NPCAP_INCLUDE_DIR}"
)

target_link_libraries(MW-Lobby-Admin-Roni PRIVATE
    Qt6::Widgets
    "${NPCAP_LIBRARY}"
    "${PACKET_LIBRARY}"
    ws2_32
    iphlpapi
    advapi32
)

if(MSVC)
    target_compile_options(MW-Lobby-Admin-Roni PRIVATE /W4 /permissive-)
    target_link_options(MW-Lobby-Admin-Roni PRIVATE "/DELAYLOAD:wpcap.dll" "/DELAYLOAD:Packet.dll")
    target_link_libraries(MW-Lobby-Admin-Roni PRIVATE delayimp)
endif()
