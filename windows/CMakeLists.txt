cmake_minimum_required(VERSION 3.22)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../VERSION" ROUTELOOM_VERSION LIMIT_COUNT 1)
if(DEFINED ENV{RELEASE_VERSION})
  set(ROUTELOOM_VERSION "$ENV{RELEASE_VERSION}")
endif()
project(RouteLoom VERSION ${ROUTELOOM_VERSION} LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
enable_testing()
if(MSVC)
  add_compile_options(/utf-8 /EHsc)
endif()

# Pure C++ policy can be checked without the Windows SDK or a live VPN.
add_library(policy OBJECT
  service/credentials.cpp
  service/importer.cpp
  service/reconnect.cpp
  network/dns_line.cpp
  network/forward/fake.cpp
  network/forward/multi.cpp
  network/manager.cpp
  network/prefix.cpp
  network/proxy.cpp
)
target_include_directories(policy PRIVATE .)
add_executable(policy_tests tests/policy.cpp tests/multi.cpp $<TARGET_OBJECTS:policy>)
target_include_directories(policy_tests PRIVATE .)
add_test(NAME policy COMMAND policy_tests)
add_executable(layout_tests tests/layout.cpp)
target_include_directories(layout_tests PRIVATE .)
add_test(NAME layout COMMAND layout_tests)
if(NOT WIN32)
  message(STATUS "Building the portable policy and layout tests")
  return()
endif()

add_compile_definitions(_WIN32_WINNT=0x0A00 UNICODE _UNICODE)
add_executable(RouteLoomProvision packaging/provision.cpp)
add_executable(RouteLoomRoutes packaging/route_guard.cpp)
set_target_properties(RouteLoomRoutes RouteLoomProvision PROPERTIES MSVC_RUNTIME_LIBRARY "MultiThreaded")
target_link_libraries(RouteLoomRoutes PRIVATE iphlpapi ws2_32 shell32 ole32 uuid)
target_link_libraries(RouteLoomProvision PRIVATE advapi32 setupapi cfgmgr32 shell32 ole32 uuid version)
add_library(client STATIC
  $<TARGET_OBJECTS:policy>
  service/adapters.cpp
  service/session.cpp
  service/platform.cpp
  network/route_events.cpp
  network/monitor.cpp
  network/health.cpp
  network/routes.cpp
  network/guard.cpp
  network/dns.cpp
  network/resolvers.cpp
)
target_include_directories(client PUBLIC .)
target_compile_definitions(client PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(client PUBLIC windowsapp iphlpapi ws2_32 crypt32 advapi32 ktmw32 wininet shell32 ole32 uuid bcrypt)
configure_file(packaging/client.rc "${CMAKE_CURRENT_BINARY_DIR}/client.rc" @ONLY)
# Keep the WinRT JSON projection in each executable to match its SDK headers.
add_executable(client_tests tests/client.cpp service/profile.cpp)
target_link_libraries(client_tests PRIVATE client winhttp)
add_test(NAME client COMMAND client_tests)
