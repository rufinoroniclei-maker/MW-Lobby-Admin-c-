cmake_minimum_required(VERSION 3.21)
project(MW3Local VERSION 1.0 LANGUAGES CXX)
find_package(Qt6 6.8 REQUIRED COMPONENTS Widgets)
qt_add_executable(MW3-Lobby-Admin WIN32 main.cpp steam_view.h steam_tail.h steam_view_tests.h
    ../src/mw3_local.h ../src/mw3_log.h ../src/mw3_sources.h ../src/mw3_list.h
    ../src/mw_diagnostics.h ../src/mw_diagnostics_tests.h)
target_include_directories(MW3-Lobby-Admin PRIVATE ../src)
target_compile_features(MW3-Lobby-Admin PRIVATE cxx_std_17)
target_link_libraries(MW3-Lobby-Admin PRIVATE Qt6::Widgets)
if(MSVC)
    target_compile_options(MW3-Lobby-Admin PRIVATE /utf-8 /W4)
endif()
