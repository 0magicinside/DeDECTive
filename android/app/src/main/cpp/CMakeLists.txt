cmake_minimum_required(VERSION 3.22.1)
project(dedective_native LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_library(dedective_native SHARED
    dedective_jni.c
    rtlsdr_jni.c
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

# Android 15/16 (16 KB ELF page alignment) + NDK log & math + integrated RTL-SDR USB driver
if(ANDROID)
    include(FetchContent)
    FetchContent_Declare(
        libusb_src
        GIT_REPOSITORY https://github.com/libusb/libusb.git
        GIT_TAG v1.0.27
        GIT_SHALLOW TRUE
    )
    FetchContent_Declare(
        rtlsdr_src
        GIT_REPOSITORY https://github.com/osmocom/rtl-sdr.git
        GIT_TAG v2.0.2
        GIT_SHALLOW TRUE
    )
    FetchContent_GetProperties(libusb_src)
    if(NOT libusb_src_POPULATED)
        FetchContent_Populate(libusb_src)
    endif()
    FetchContent_GetProperties(rtlsdr_src)
    if(NOT rtlsdr_src_POPULATED)
        FetchContent_Populate(rtlsdr_src)
    endif()

    add_library(usb1_android STATIC
        "${libusb_src_SOURCE_DIR}/libusb/core.c"
        "${libusb_src_SOURCE_DIR}/libusb/descriptor.c"
        "${libusb_src_SOURCE_DIR}/libusb/hotplug.c"
        "${libusb_src_SOURCE_DIR}/libusb/io.c"
        "${libusb_src_SOURCE_DIR}/libusb/sync.c"
        "${libusb_src_SOURCE_DIR}/libusb/strerror.c"
        "${libusb_src_SOURCE_DIR}/libusb/os/linux_usbfs.c"
        "${libusb_src_SOURCE_DIR}/libusb/os/events_posix.c"
        "${libusb_src_SOURCE_DIR}/libusb/os/threads_posix.c"
        "${libusb_src_SOURCE_DIR}/libusb/os/linux_netlink.c"
    )
    target_include_directories(usb1_android PUBLIC
        "${libusb_src_SOURCE_DIR}/libusb"
    )
    target_include_directories(usb1_android PRIVATE
        "${libusb_src_SOURCE_DIR}/android"
        "${libusb_src_SOURCE_DIR}/libusb/os"
    )
    target_compile_options(usb1_android PRIVATE -O3 -fPIC -fvisibility=hidden -pthread)

    add_library(rtlsdr_android STATIC
        "${CMAKE_CURRENT_SOURCE_DIR}/rtlsdr_android_fd.c"
        "${rtlsdr_src_SOURCE_DIR}/src/tuner_e4k.c"
        "${rtlsdr_src_SOURCE_DIR}/src/tuner_fc0012.c"
        "${rtlsdr_src_SOURCE_DIR}/src/tuner_fc0013.c"
        "${rtlsdr_src_SOURCE_DIR}/src/tuner_fc2580.c"
        "${rtlsdr_src_SOURCE_DIR}/src/tuner_r82xx.c"
    )
    target_include_directories(rtlsdr_android PUBLIC
        "${rtlsdr_src_SOURCE_DIR}/include"
    )
    target_include_directories(rtlsdr_android PRIVATE
        "${rtlsdr_src_SOURCE_DIR}/src"
    )
    target_compile_options(rtlsdr_android PRIVATE -O3 -fPIC -Wno-unused-function -Wno-sign-compare)
    target_link_libraries(rtlsdr_android PUBLIC usb1_android)

    target_compile_definitions(dedective_native PRIVATE HAVE_RTLSDR_ANDROID=1)
    target_link_options(dedective_native PRIVATE -Wl,-z,max-page-size=16384)
    find_library(log-lib log)
    target_link_libraries(dedective_native PRIVATE rtlsdr_android usb1_android ${log-lib} m)
else()
    target_link_libraries(dedective_native PRIVATE m)
endif()
