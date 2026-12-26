cmake_minimum_required(VERSION 3.22.1)
project(dedective_native LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_library(dedective_native SHARED
    dedective_jni.c
    dsc_cipher.c
    dsc_collector.c
    dsc_solver.c
    dsaa.c
    dsaa_attack.c
)

target_include_directories(dedective_native PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
)

target_compile_options(dedective_native PRIVATE
    -O3
    -Wall
    -Wextra
    -Wno-unused-parameter
)

# OpenMP acceleration (bit-sliced DSC solver + PRNG/combo sweeps)
find_package(OpenMP COMPONENTS C QUIET)
if(OpenMP_C_FOUND)
    target_link_libraries(dedective_native PRIVATE OpenMP::OpenMP_C)
    if(ANDROID)
        target_link_options(dedective_native PRIVATE -static-openmp)
    endif()
endif()

# Android 15/16 (16 KB ELF page alignment) + NDK log & math
if(ANDROID)
    target_link_options(dedective_native PRIVATE -Wl,-z,max-page-size=16384)
    find_library(log-lib log)
    target_link_libraries(dedective_native PRIVATE ${log-lib} m)
else()
    target_link_libraries(dedective_native PRIVATE m)
endif()
