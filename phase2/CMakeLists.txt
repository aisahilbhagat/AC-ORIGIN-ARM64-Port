cmake_minimum_required(VERSION 3.20)
project(acorigins_arm64 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_NINJA_FORCE_RESPONSE_FILE ON)

# Cross compilation is driven by the NDK CMake toolchain file:
#   cmake -G Ninja -DCMAKE_TOOLCHAIN_FILE=$NDK/build/cmake/android.toolchain.cmake \
#         -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-29 ..
if(NOT ANDROID_ABI)
  set(ANDROID_ABI arm64-v8a)
endif()

add_compile_options(
  -O1
  -fPIC
  -fno-strict-aliasing
  -ffunction-sections
  -fdata-sections
  -march=armv8-a+crypto
  -Wno-gnu-anonymous-struct
  -Wno-nested-anon-types
  -Wno-unused-variable
  -Wno-unused-function
  -Wno-unused-label
  -Wno-unused-but-set-variable
  -Wno-parentheses
  -Wno-dangling-else
  -Wno-unknown-pragmas
)

# Override Release to -O1 (was -O3 from toolchain), keep -O2 only on batch_01
set(CMAKE_CXX_FLAGS_RELEASE "-O1 -DNDEBUG")

set(AC_INCLUDES
  ${CMAKE_CURRENT_SOURCE_DIR}/include
  ${CMAKE_CURRENT_SOURCE_DIR}/src/shim
  ${CMAKE_CURRENT_SOURCE_DIR}/src/runtime
)

file(GLOB AC_GENERATED_SOURCES CONFIGURE_DEPENDS
  ${CMAKE_CURRENT_SOURCE_DIR}/src/generated/*/*.cpp)
file(GLOB AC_BATCH01_SOURCES CONFIGURE_DEPENDS
  ${CMAKE_CURRENT_SOURCE_DIR}/src/generated/batch_01*/*.cpp)
file(GLOB AC_BATCH03_SOURCES CONFIGURE_DEPENDS
  ${CMAKE_CURRENT_SOURCE_DIR}/src/generated/batch_03*/*.cpp)

# Optimisation policy: generated shards at -O1 -g0 for faster local rebuilds
# and lower RAM usage (link_sym.cmd and target_link_options already pass
# -Wl,--strip-debug, while .symtab + -funwind-tables remain intact).
set_source_files_properties(${AC_BATCH01_SOURCES} PROPERTIES COMPILE_OPTIONS "-O1")
set_source_files_properties(${AC_BATCH03_SOURCES} PROPERTIES COMPILE_OPTIONS "-O1")

# Force-include SSE xlate wrapper and apply -O1 -g0 for generated shards only
# (not runtime/shims). Keeps ac_runtime.hpp and phase2/src/generated/* untouched.
set_property(SOURCE ${AC_GENERATED_SOURCES} APPEND PROPERTY
  COMPILE_OPTIONS "-O1" "-g0" "-include" "${CMAKE_CURRENT_SOURCE_DIR}/include/sse_xlate_wrap.hpp")

set(AC_CORE_SOURCES
  ${CMAKE_CURRENT_SOURCE_DIR}/src/runtime/runtime.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/src/runtime/ac_sse42_helpers.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/src/shim/host_core.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/src/shim/host_win32.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/src/shim/host_misc.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/src/generated_shims/import_shims.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/src/quarantine/quarantined_stubs.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/src/android_host/host_android.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/src/android_host/hardware_gate.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/src/android_host/input_bridge.cpp
  # Phase 3: io_uring forge streaming, Oodle, XAudio2/AAudio, Bink/MediaCodec
  ${CMAKE_CURRENT_SOURCE_DIR}/../phase3/src/io/forge_io_uring.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/../phase3/src/io/oodle_bridge.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/../phase3/src/audio/xaudio2_aaudio.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/../phase3/src/video/bink_mediacodec.cpp
  # Phase 4: D3D11→Vulkan 1.3 backend
  ${CMAKE_CURRENT_SOURCE_DIR}/../phase4/src/gfx/vk_backend.cpp
)

file(GLOB AC_STUB_LIBS ${CMAKE_CURRENT_SOURCE_DIR}/lib/${ANDROID_ABI}/librea_stub_*.a)

add_library(acorigins SHARED
  ${AC_CORE_SOURCES}
  ${AC_GENERATED_SOURCES}
)

target_include_directories(acorigins PRIVATE
  ${AC_INCLUDES}
  ${CMAKE_CURRENT_SOURCE_DIR}/../phase3/include
  ${CMAKE_CURRENT_SOURCE_DIR}/../phase3/src/io
  ${CMAKE_CURRENT_SOURCE_DIR}/../phase3/src/audio
  ${CMAKE_CURRENT_SOURCE_DIR}/../phase3/src/video
  ${CMAKE_CURRENT_SOURCE_DIR}/../phase4/src/gfx
)
target_link_libraries(acorigins PRIVATE ${AC_STUB_LIBS} log atomic android aaudio mediandk vulkan)
target_link_options(acorigins PRIVATE
  -Wl,--no-undefined
  -Wl,--gc-sections
  # runtime.cpp defines host replacements for truncated lifted bodies; the
  # first definition (runtime.cpp.o) wins over the generated one.
  -Wl,--allow-multiple-definition
  -Wl,--strip-debug
  -Wl,--threads=1
  -Wl,-z,max-page-size=16384
  -Wl,-soname,libacorigins.so
  -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map
)

# Strip unneeded symbols post-build (removes internal sub_XXXXXXXX, debug info)
add_custom_command(TARGET acorigins POST_BUILD
  COMMAND ${CMAKE_ANDROID_NDK}/toolchains/llvm/prebuilt/${CMAKE_HOST_SYSTEM_NAME}-x86_64/bin/llvm-strip
          --strip-unneeded $<TARGET_FILE:acorigins>
  COMMENT "Stripping libacorigins.so"
)

set_target_properties(acorigins PROPERTIES OUTPUT_NAME acorigins)
