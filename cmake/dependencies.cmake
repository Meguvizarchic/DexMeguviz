set(DMG_DEPENDENCY_ROOT "${CMAKE_CURRENT_LIST_DIR}/../third_party")
# miniz's own mz_crc32() is a one-byte-at-a-time table walk. USE_EXTERNAL_MZCRC
# is the upstream-supported hook that makes miniz.c only declare mz_crc32() and
# take the definition from another object; src/source/crc32_fast.c supplies an
# ARMv8-CRC32 / slice-by-8 implementation with identical semantics. The define
# is PRIVATE because miniz.c is the only consumer of it.
add_library(dmg_miniz STATIC "${DMG_DEPENDENCY_ROOT}/miniz/miniz.c"
  "${CMAKE_CURRENT_LIST_DIR}/../src/source/crc32_fast.c")
target_include_directories(dmg_miniz PUBLIC "${DMG_DEPENDENCY_ROOT}/miniz")
# MINIZ_NO_DEFLATE_APIS also defines MINIZ_NO_ARCHIVE_WRITING_APIS upstream.
target_compile_definitions(dmg_miniz PUBLIC MINIZ_NO_STDIO MINIZ_NO_TIME
  MINIZ_NO_DEFLATE_APIS
  MINIZ_NO_ZLIB_COMPATIBLE_NAMES MINIZ_NO_MALLOC
  PRIVATE USE_EXTERNAL_MZCRC)
set_target_properties(dmg_miniz PROPERTIES POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden)

# Raw-DEFLATE decoder for the fast APK scanner and, through strict_inflate.c, for
# opening APK sources. ON by default since iteration294:
# libdeflate's decompressor measured 1.9x tinfl on the same input, -24% on host
# scan() and -23% device query_ms. Only the decompression half is vendored: no
# compressor, no zlib/gzip wrappers, no adler32/crc32 (the project keeps its own
# hardware-accelerated mz_crc32), and util/CPU-feature glue. Set
# -DDMG_INFLATE_LIBDEFLATE=OFF to fall back to the miniz/tinfl extraction path;
# when OFF nothing here is built.
# The Android Gradle binding passes a fixed CMake argument list, so it cannot add
# -DDMG_INFLATE_LIBDEFLATE on its own. A *fresh* configure may therefore take the
# default from the environment. A cached value (including one from -D on the
# command line) always wins, so an existing build directory keeps its own setting.
if(DEFINED ENV{DMG_INFLATE_LIBDEFLATE} AND NOT DEFINED CACHE{DMG_INFLATE_LIBDEFLATE})
  set(DMG_INFLATE_LIBDEFLATE_DEFAULT "$ENV{DMG_INFLATE_LIBDEFLATE}")
else()
  set(DMG_INFLATE_LIBDEFLATE_DEFAULT ON)
endif()
option(DMG_INFLATE_LIBDEFLATE "Inflate DEFLATE ZIP entries with libdeflate (MIT) instead of miniz"
  ${DMG_INFLATE_LIBDEFLATE_DEFAULT})
unset(DMG_INFLATE_LIBDEFLATE_DEFAULT)
if(DMG_INFLATE_LIBDEFLATE)
  set(DMG_LIBDEFLATE_ROOT "${DMG_DEPENDENCY_ROOT}/libdeflate")
  add_library(dmg_libdeflate STATIC
    "${DMG_LIBDEFLATE_ROOT}/lib/deflate_decompress.c"
    "${DMG_LIBDEFLATE_ROOT}/lib/utils.c"
    "${DMG_LIBDEFLATE_ROOT}/lib/x86/cpu_features.c"
    "${DMG_LIBDEFLATE_ROOT}/lib/arm/cpu_features.c"
    "${CMAKE_CURRENT_LIST_DIR}/../src/source/archive/strict_inflate.c")
  target_include_directories(dmg_libdeflate PUBLIC "${DMG_LIBDEFLATE_ROOT}")
  # INTERFACE so consumers of src/fast/native_apk_scan.cpp compile the libdeflate
  # branch; libdeflate's own C files do not need the switch.
  target_compile_definitions(dmg_libdeflate INTERFACE DMG_INFLATE_LIBDEFLATE=1)
  set_target_properties(dmg_libdeflate PROPERTIES POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden)
  # dmg_miniz is the ZIP/compression dependency every consumer already links
  # (core, JNI shared library, host test and cache targets). Attaching libdeflate
  # here carries the include directory, the DMG_INFLATE_LIBDEFLATE switch and the
  # static archive to all of them without editing any existing link line, so the
  # option keeps working for the Android binding's fixed CMake argument list.
  target_link_libraries(dmg_miniz INTERFACE dmg_libdeflate)
endif()

option(DMG_WITH_SQLITE "Build the optional desktop SQLite adapter dependency" OFF)
if(DMG_WITH_SQLITE)
  if(ANDROID)
    message(FATAL_ERROR "DMG_WITH_SQLITE is a desktop-only capability")
  endif()
  add_library(dmg_sqlite STATIC "${DMG_DEPENDENCY_ROOT}/sqlite/sqlite3.c")
  target_include_directories(dmg_sqlite PUBLIC "${DMG_DEPENDENCY_ROOT}/sqlite")
  target_compile_definitions(dmg_sqlite PRIVATE SQLITE_OMIT_LOAD_EXTENSION SQLITE_THREADSAFE=1)
  set_target_properties(dmg_sqlite PROPERTIES POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden)
endif()
