# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
# Kai - CMake build. The Windows build (MSVC or clang-cl). On macOS and Linux
# the Makefile stays the build; this file also configures there, for checking.
#
#   cmake -S . -B build -G "Visual Studio 17 2022" -A x64
#   cmake --build build --config Release
#   ctest --test-dir build -C Release --output-on-failure
cmake_minimum_required(VERSION 3.21)
project(kai C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
# Static CRT: kai.exe needs no Visual C++ redistributable.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

option(KAI_RELEASE "Release build: ignore KAI_HOME / KAI_POLICY" OFF)

set(KAI_CORE
  src/util.c src/policy.c src/scan.c src/sha256.c src/audit.c src/net.c
  src/storage.c src/storage_prof.c src/storage_wall.c src/envmask.c src/grant.c src/approval_store.c src/proc.c
  src/shell.c src/winshell.c src/session.c src/agent_rules.c
  third_party/cjson/cJSON.c)
set(KAI_APP
  src/hooks.c src/install.c src/manage.c src/report.c src/health.c
  src/grant_cli.c src/status.c src/demo.c src/stats.c src/activity.c src/hooks_envmask.c)

if(WIN32)
  list(APPEND KAI_CORE src/platform_win.c
    third_party/musl-regex/regcomp.c third_party/musl-regex/regexec.c
    third_party/musl-regex/tre-mem.c)
  # No Internet wall (gateway) and no Files wall (storaged) on Windows yet.
  list(APPEND KAI_APP src/gateway_none.c src/storaged_none.c src/maskrun_win.c)
else()
  list(APPEND KAI_CORE src/platform_posix.c)
  list(APPEND KAI_APP src/gateway.c src/storaged.c src/maskrun_posix.c)
endif()

# src/kai_commit.h: the commit `kai version` reports.
find_package(Git QUIET)
set(KAI_COMMIT "unknown")
if(GIT_FOUND)
  execute_process(COMMAND ${GIT_EXECUTABLE} rev-parse --short=12 HEAD
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} OUTPUT_VARIABLE KAI_COMMIT
    OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
  execute_process(COMMAND ${GIT_EXECUTABLE} diff --quiet HEAD --
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} RESULT_VARIABLE KAI_DIRTY ERROR_QUIET)
  if(KAI_DIRTY)
    set(KAI_COMMIT "${KAI_COMMIT}-dirty")
  endif()
endif()
file(WRITE ${CMAKE_BINARY_DIR}/gen/kai_commit.h.tmp "#define KAI_COMMIT \"${KAI_COMMIT}\"\n")
configure_file(${CMAKE_BINARY_DIR}/gen/kai_commit.h.tmp ${CMAKE_BINARY_DIR}/gen/kai_commit.h COPYONLY)

function(kai_target_setup t)
  target_include_directories(${t} BEFORE PRIVATE
    ${CMAKE_BINARY_DIR}/gen include src third_party/cjson)
  if(WIN32)
    target_include_directories(${t} BEFORE PRIVATE compat/win)
    target_compile_definitions(${t} PRIVATE _CRT_SECURE_NO_WARNINGS _CRT_NONSTDC_NO_WARNINGS
      WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE)
    target_link_libraries(${t} PRIVATE advapi32 shell32 ole32 bcrypt ws2_32)
  else()
    target_compile_definitions(${t} PRIVATE _POSIX_C_SOURCE=200809L _DARWIN_C_SOURCE _GNU_SOURCE)
  endif()
  if(MSVC)
    # Force-include the POSIX mapping; /utf-8 source and execution charset.
    target_compile_options(${t} PRIVATE /FI${CMAKE_SOURCE_DIR}/compat/win/kai_win_compat.h
      /utf-8 /W3 /wd4996 /wd4244 /wd4267 /wd4018 /wd4146 /experimental:c11atomics)
  endif()
  if(KAI_RELEASE)
    target_compile_definitions(${t} PRIVATE KAI_RELEASE)
  endif()
endfunction()

# musl regex: its own warnings are not ours.
if(WIN32)
  set_source_files_properties(
    third_party/musl-regex/regcomp.c third_party/musl-regex/regexec.c
    third_party/musl-regex/tre-mem.c
    PROPERTIES COMPILE_OPTIONS "/W0;/FI${CMAKE_SOURCE_DIR}/compat/win/musl_regex_prelude.h")
endif()

add_library(libkai STATIC ${KAI_CORE})
set_target_properties(libkai PROPERTIES OUTPUT_NAME kai_core)
kai_target_setup(libkai)

add_executable(kai src/main.c ${KAI_APP})
kai_target_setup(kai)
target_link_libraries(kai PRIVATE libkai)
if(WIN32)
  # UTF-8 active code page + long paths (compat/win/kai.manifest).
  target_sources(kai PRIVATE compat/win/kai.rc)
  target_link_options(kai PRIVATE /MANIFEST:NO)
endif()

# kai-mask: the one program that opens a .env for an agent (kai run, kai show).
if(WIN32)
  add_executable(kai-mask src/kai_mask_win.c)
  kai_target_setup(kai-mask)
  target_link_libraries(kai-mask PRIVATE libkai)
  target_sources(kai-mask PRIVATE compat/win/kai.rc)
  target_link_options(kai-mask PRIVATE /MANIFEST:NO)
  add_dependencies(kai kai-mask)
  install(TARGETS kai-mask RUNTIME DESTINATION .)
endif()

# Test-only binary with the policy test seam (never shipped), like the Makefile.
add_executable(kai-test src/main.c ${KAI_APP})
kai_target_setup(kai-test)
target_compile_definitions(kai-test PRIVATE KAI_TEST_DIRECT_POLICY)
target_link_libraries(kai-test PRIVATE libkai)
if(WIN32)
  target_sources(kai-test PRIVATE compat/win/kai.rc)
  target_link_options(kai-test PRIVATE /MANIFEST:NO)
endif()

# ---- tests ----
enable_testing()
add_executable(kai_unit_tests tests/run_tests.c)
kai_target_setup(kai_unit_tests)
target_link_libraries(kai_unit_tests PRIVATE libkai)
set_target_properties(kai_unit_tests PROPERTIES OUTPUT_NAME run_tests)   # its agent rule matches *run_tests*
add_test(NAME unit COMMAND kai_unit_tests WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
if(WIN32)   # the tests' /tmp is \tmp on this drive
  file(MAKE_DIRECTORY /tmp)
endif()

# 2.0's portable suites
foreach(t preview4_tests preview5_tests mask/run_mask_tests)
  get_filename_component(n ${t} NAME)
  add_executable(${n} tests/${t}.c)
  kai_target_setup(${n})
  target_link_libraries(${n} PRIVATE libkai)
  if(WIN32)
    target_sources(${n} PRIVATE compat/win/kai.rc)
    target_link_options(${n} PRIVATE /MANIFEST:NO)
  endif()
  add_test(NAME ${n} COMMAND ${n} WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endforeach()

if(WIN32)
  add_executable(kai_win_tests tests/windows/run_win_tests.c src/install.c src/health.c)
  kai_target_setup(kai_win_tests)
  target_link_libraries(kai_win_tests PRIVATE libkai)
  target_sources(kai_win_tests PRIVATE compat/win/kai.rc)
  target_link_options(kai_win_tests PRIVATE /MANIFEST:NO)
  add_test(NAME windows COMMAND kai_win_tests)

  add_executable(kai_watch_tests tests/windows/run_watch_tests.c src/watch.c)
  kai_target_setup(kai_watch_tests)
  target_link_libraries(kai_watch_tests PRIVATE libkai)
  target_sources(kai_watch_tests PRIVATE compat/win/kai.rc)
  target_link_options(kai_watch_tests PRIVATE /MANIFEST:NO)
  add_test(NAME watch COMMAND kai_watch_tests)

  # kaicore.dll: libkai for the Windows app, which calls the same functions
  # in-process as the macOS app (pause, daily counts), as Kai.app links libkai.
  add_library(kaicore SHARED ${KAI_CORE})
  kai_target_setup(kaicore)
  set_target_properties(kaicore PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
  target_link_libraries(kaicore PRIVATE ws2_32 advapi32 bcrypt shell32 ole32)
  target_sources(kaicore PRIVATE compat/win/kai.rc)
  target_link_options(kaicore PRIVATE /MANIFEST:NO)

  # Kai Watch: the LocalSystem service (ETW). Small on purpose: libkai's core
  # plus the watch logic, no UI, no model.
  add_executable(kaisvc service/win/kaisvc.c service/win/etw.c src/watch.c)
  kai_target_setup(kaisvc)
  target_include_directories(kaisvc PRIVATE src service/win)
  target_link_libraries(kaisvc PRIVATE libkai tdh advapi32 wintrust crypt32 wtsapi32 userenv shell32 ole32 ws2_32)
  target_sources(kaisvc PRIVATE compat/win/kai.rc)
  target_link_options(kaisvc PRIVATE /MANIFEST:NO)

  # Live ETW + service lifecycle tests: need an elevated shell (CI runners
  # are); skipped (77) otherwise.
  add_test(NAME watch-live
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass -File ${CMAKE_SOURCE_DIR}/tests/windows/run_watch_live.ps1
            -Bin $<TARGET_FILE_DIR:kaisvc> -CpuMinutes 0)
  set_tests_properties(watch-live PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 600)
endif()

find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_FOUND)
  add_test(NAME escape
    COMMAND ${Python3_EXECUTABLE} -I tests/escape/run_escape.py $<TARGET_FILE:kai>
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
  if(WIN32)
    add_test(NAME windows-env
      COMMAND ${Python3_EXECUTABLE} -I tests/windows/run_win_env_tests.py $<TARGET_FILE:kai>
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
    add_test(NAME windows-check
      COMMAND ${Python3_EXECUTABLE} -I tests/windows/run_win_check_tests.py
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
    add_test(NAME windows-hooks
      COMMAND ${Python3_EXECUTABLE} -I tests/windows/run_win_hook_tests.py $<TARGET_FILE:kai>
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
  endif()
endif()

# cmake --install build --config Release --prefix "%LOCALAPPDATA%\Programs\Kai"
# puts kai.exe where Kai's checks treat it as Kai's own program (kai_program).
install(TARGETS kai RUNTIME DESTINATION .)
