cmake_minimum_required(VERSION 3.16)

# Firmware version: devices install an OTA update when the published one is
# newer (tools/publish/make_manifest.py --firmware-version must match).
set(PROJECT_VER "0.12.0")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(pockethole)

# Bypass protection: inject our IPv4 input hook into lwIP
# (see main/lwip_hooks/pockethole_lwip_hooks.h and main/bypass_guard.c).
idf_component_get_property(lwip lwip COMPONENT_LIB)
target_compile_options(${lwip} PRIVATE "-I${PROJECT_DIR}/main/lwip_hooks")
target_compile_definitions(${lwip} PRIVATE "-DESP_IDF_LWIP_HOOK_FILENAME=\"pockethole_lwip_hooks.h\"")
