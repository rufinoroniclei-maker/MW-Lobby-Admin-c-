cmake_minimum_required(VERSION 3.21)
project(MW_Lobby_Admin_Roni VERSION 1.0.0 LANGUAGES C CXX)

execute_process(
    COMMAND git rev-parse --short=12 HEAD
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    OUTPUT_VARIABLE MW2_LOBBY_ADMIN_GIT_COMMIT
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
)
if(NOT MW2_LOBBY_ADMIN_GIT_COMMIT)
    set(MW2_LOBBY_ADMIN_GIT_COMMIT "unknown")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

# Capstone is pinned to a verified stable release commit. Only x86 decoding is
# compiled; the library is linked statically into the diagnostic application.
include(FetchContent)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(BUILD_STATIC_LIBS ON CACHE BOOL "" FORCE)
set(BUILD_STATIC_RUNTIME OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_CSTOOL OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_CSTEST OFF CACHE BOOL "" FORCE)
set(CAPSTONE_INSTALL OFF CACHE BOOL "" FORCE)
set(CAPSTONE_ARCHITECTURE_DEFAULT OFF CACHE BOOL "" FORCE)
set(CAPSTONE_X86_SUPPORT ON CACHE BOOL "" FORCE)
FetchContent_Declare(capstone
    GIT_REPOSITORY https://github.com/capstone-engine/capstone.git
    GIT_TAG 022575848782a4801fd150fdbc927effcbca0864
    GIT_SHALLOW FALSE
)
FetchContent_MakeAvailable(capstone)

# The MW2 bridge performs one signature-checked, reversible byte patch.
# It no longer installs detours, so MinHook is intentionally not a dependency.

find_package(Qt6 6.5 REQUIRED COMPONENTS Widgets Concurrent)
find_path(NPCAP_INCLUDE_DIR NAMES pcap.h REQUIRED)
find_library(NPCAP_LIBRARY NAMES wpcap REQUIRED)
find_library(PACKET_LIBRARY NAMES Packet REQUIRED)

qt_add_executable(MW-Lobby-Admin-Roni
    src/main.cpp
    src/mw3_list.h
    src/mw3_contrast.h
    src/mw3_image.h
    src/mw3_totals.h
    src/mw3_ocr.h
    src/mw3_ocr.cpp
    src/mw3_log.h
    src/mw_diagnostics.h
    src/mw_diagnostics_tests.h
    src/x64_disassembler.cpp
    src/x64_disassembler.h
    src/mw2_forcehost_profile.h
    src/iw4x_nat_migration_profile.h
    src/iw4x_x64_reference.h
    src/iw4x_oob_protocol.cpp
    src/iw4x_oob_protocol.h
)

target_compile_definitions(MW-Lobby-Admin-Roni PRIVATE
    MW2_LOBBY_ADMIN_GIT_COMMIT="${MW2_LOBBY_ADMIN_GIT_COMMIT}"
)

target_include_directories(MW-Lobby-Admin-Roni PRIVATE
    "${NPCAP_INCLUDE_DIR}"
)

target_link_libraries(MW-Lobby-Admin-Roni PRIVATE
    Qt6::Widgets
    Qt6::Concurrent
    "${NPCAP_LIBRARY}"
    "${PACKET_LIBRARY}"
    ws2_32
    iphlpapi
    advapi32
    capstone_static
)

if(MSVC)
    target_compile_options(MW-Lobby-Admin-Roni PRIVATE /W4 /permissive-)
    target_link_options(MW-Lobby-Admin-Roni PRIVATE "/DELAYLOAD:wpcap.dll" "/DELAYLOAD:Packet.dll")
    target_link_libraries(MW-Lobby-Admin-Roni PRIVATE delayimp)
endif()

# In-process x64 bridge. Its DLL is deployed beside the Qt application.
add_library(mw2_forcehost_x64 SHARED
    src/mw2_forcehost_x64.cpp
    src/mw2_forcehost_profile.h
)
target_include_directories(mw2_forcehost_x64 PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
set_target_properties(mw2_forcehost_x64 PROPERTIES
    PREFIX ""
    OUTPUT_NAME "mw2_forcehost_x64"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)
if(MSVC)
    target_compile_options(mw2_forcehost_x64 PRIVATE /W4 /permissive-)
endif()
