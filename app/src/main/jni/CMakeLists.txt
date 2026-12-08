cmake_minimum_required(VERSION 3.22)
project(dfcore)
enable_language(ASM)

set(JNI_DIR ${CMAKE_CURRENT_SOURCE_DIR})

set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} -I${JNI_DIR}")
set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS} -I${JNI_DIR} -Wall -Wextra -fno-stack-protector -fomit-frame-pointer")

# ── payloads ─────────────────────────────────────────────────────────
# Each payload is one .S file: data section, frame_head.inc, the service
# body, then frame_tail.inc. Add a new entry here to add a payload.
set(PAYLOAD_SRC
    "${JNI_DIR}/payload_relay.S"
)

# ── dfcore ───────────────────────────────────────────────────────────
# AGP only packages lib*.so, so the executable is named libdfcore.so and
# lands in nativeLibraryDir, which is executable; the app data dir is not.
add_executable(dfcore
    exp.c
    injector.c
    elf_parser.c
    ${PAYLOAD_SRC}
)
set_target_properties(dfcore PROPERTIES
    PREFIX "lib"
    SUFFIX ".so"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}"
)

target_link_libraries(dfcore log)
target_link_options(dfcore PRIVATE -Wl,-z,max-page-size=16384)
