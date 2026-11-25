cmake_minimum_required(VERSION 3.13)

project(sv2cc VERSION 0.1.0 LANGUAGES C)

# C11 is the floor: the code has to build with ESP-IDF's toolchain as well as
# with whatever DATUM Gateway builds with.
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(SV2_BUILD_TOOLS "Build the pool and miner simulators" ON)
option(SV2_BUILD_TESTS "Build the unit tests" ON)
option(SV2_BUILD_BENCH "Build the protocol micro-benchmark" ON)
# The same protocol interface on top of the SRI Rust crates (sri-capi/):
# builds a second library and the tools, benchmark and tests against it.
# Needs sv2_sri from sri-capi/build.sh on PKG_CONFIG_PATH.
option(SV2_SRI "Also build the SRI-backed protocol layer from sri-capi/" OFF)
option(SV2_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(SV2_WERROR "Treat warnings as errors" ON)

find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
pkg_check_modules(SODIUM REQUIRED libsodium)
# ElligatorSwift arrived in libsecp256k1 0.4.0; distro packages older than
# that (Ubuntu 24.04 ships 0.2.0) cannot do the SV2 handshake.
pkg_check_modules(SECP256K1 REQUIRED libsecp256k1>=0.4.0)

include(CheckIncludeFile)
set(CMAKE_REQUIRED_INCLUDES ${SECP256K1_INCLUDE_DIRS})
check_include_file(secp256k1_ellswift.h HAVE_SECP256K1_ELLSWIFT_H)
if(NOT HAVE_SECP256K1_ELLSWIFT_H)
	message(FATAL_ERROR "libsecp256k1 was built without the ellswift module; rebuild it with -DSECP256K1_ENABLE_MODULE_ELLSWIFT=ON")
endif()

set(SV2_WARNINGS -Wall -Wextra -Wshadow -Wvla -Wstrict-prototypes -Wmissing-prototypes -Wpointer-arith -Wcast-qual -Wformat=2)
if(SV2_WERROR)
	list(APPEND SV2_WARNINGS -Werror)
endif()

# Backend-neutral: built into both protocol libraries
set(SV2_NEUTRAL_SOURCES src/sv2_base58.c src/sv2_keyfile.c)

add_library(sv2 STATIC
	src/sv2_codec.c
	src/sv2_crypto_sodium.c
	src/sv2_frame.c
	src/sv2_msg_common.c
	src/sv2_msg_mining.c
	src/sv2_noise.c
	${SV2_NEUTRAL_SOURCES}
)
target_include_directories(sv2 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src ${SODIUM_INCLUDE_DIRS} ${SECP256K1_INCLUDE_DIRS})
target_link_directories(sv2 PUBLIC ${SODIUM_LIBRARY_DIRS} ${SECP256K1_LIBRARY_DIRS})
target_link_libraries(sv2 PUBLIC ${SODIUM_LIBRARIES} ${SECP256K1_LIBRARIES})
target_compile_options(sv2 PRIVATE ${SV2_WARNINGS} ${SODIUM_CFLAGS_OTHER} ${SECP256K1_CFLAGS_OTHER})
# The library must never assume the host word size or alignment rules.
target_compile_definitions(sv2 PUBLIC _FORTIFY_SOURCE=2)

if(SV2_SANITIZE)
	set(SV2_SAN_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
	target_compile_options(sv2 PUBLIC ${SV2_SAN_FLAGS})
	target_link_options(sv2 PUBLIC ${SV2_SAN_FLAGS})
endif()

# Keep the runtime search path so a libsecp256k1 installed in a prefix
# (needed on distros without 0.4+) is found without LD_LIBRARY_PATH.
set(CMAKE_BUILD_RPATH ${SECP256K1_LIBRARY_DIRS} ${SODIUM_LIBRARY_DIRS})

if(SV2_BUILD_TESTS)
	enable_testing()
	add_executable(sv2_tests src/sv2_tests.c)
	target_link_libraries(sv2_tests PRIVATE sv2)
	target_compile_options(sv2_tests PRIVATE ${SV2_WARNINGS})
	add_test(NAME unit COMMAND sv2_tests)
endif()

if(SV2_BUILD_TOOLS)
	add_executable(sv2_pool_sim tools/sv2_pool_sim.c tools/sv2_tool_net.c tools/sv2_share.c tools/sv2_sha256.c)
	target_link_libraries(sv2_pool_sim PRIVATE sv2)
	target_compile_options(sv2_pool_sim PRIVATE ${SV2_WARNINGS})
	
	add_executable(sv2_miner_sim tools/sv2_miner_sim.c tools/sv2_tool_net.c tools/sv2_share.c tools/sv2_sha256.c)
	target_link_libraries(sv2_miner_sim PRIVATE Threads::Threads)
	target_link_libraries(sv2_miner_sim PRIVATE sv2)
	target_compile_options(sv2_miner_sim PRIVATE ${SV2_WARNINGS})
	
	add_executable(sv2_cert tools/sv2_cert.c)
	target_link_libraries(sv2_cert PRIVATE sv2)
	target_compile_options(sv2_cert PRIVATE ${SV2_WARNINGS})
	
	if(SV2_BUILD_TESTS)
		add_test(NAME cert_tool COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/cert_tool.sh $<TARGET_FILE:sv2_cert>)
		add_test(NAME end_to_end COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/end_to_end.sh $<TARGET_FILE:sv2_pool_sim> $<TARGET_FILE:sv2_miner_sim>)
		# Cross-implementation test against the SRI crates; see interop/README.md
		set(SV2_SRI_PEER "" CACHE FILEPATH "Path to the sri_peer binary built from interop/")
		if(SV2_SRI_PEER)
			add_test(NAME interop COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/interop.sh $<TARGET_FILE:sv2_pool_sim> $<TARGET_FILE:sv2_miner_sim> ${SV2_SRI_PEER})
		endif()
	endif()
endif()

if(SV2_BUILD_BENCH)
	add_executable(sv2_bench tools/sv2_bench.c)
	target_link_libraries(sv2_bench PRIVATE sv2 m)
	target_compile_options(sv2_bench PRIVATE ${SV2_WARNINGS})
endif()

# sri-capi/shim/sv2_backend_sri.c implements sv2.cc's interface on top of
# libsv2_sri and replaces every src/sv2_*.c; its sv2_noise.h replaces
# src/sv2_noise.h and its secp256k1.h stands in for libsecp256k1's, so the
# shim directory must come first.  See doc/SRI_BACKEND.md.
if(SV2_SRI)
	pkg_check_modules(SRICAPI REQUIRED sv2_sri)
	add_library(sv2sri STATIC sri-capi/shim/sv2_backend_sri.c ${SV2_NEUTRAL_SOURCES})
	target_include_directories(sv2sri PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/sri-capi/shim ${CMAKE_CURRENT_SOURCE_DIR}/src ${SRICAPI_INCLUDE_DIRS})
	target_link_directories(sv2sri PUBLIC ${SRICAPI_LIBRARY_DIRS})
	target_link_libraries(sv2sri PUBLIC ${SRICAPI_LIBRARIES} ${SRICAPI_LDFLAGS_OTHER})
	target_compile_options(sv2sri PRIVATE ${SV2_WARNINGS})
	if(SV2_SANITIZE)
		target_compile_options(sv2sri PUBLIC ${SV2_SAN_FLAGS})
		target_link_options(sv2sri PUBLIC ${SV2_SAN_FLAGS})
	endif()

	if(SV2_BUILD_BENCH)
		add_executable(sv2_bench_sri tools/sv2_bench.c)
		target_link_libraries(sv2_bench_sri PRIVATE sv2sri m)
		target_compile_options(sv2_bench_sri PRIVATE ${SV2_WARNINGS})
		target_compile_definitions(sv2_bench_sri PRIVATE SV2_BENCH_BACKEND="SRI")
	endif()

	if(SV2_BUILD_TOOLS)
		add_executable(sv2_pool_sim_sri tools/sv2_pool_sim.c tools/sv2_tool_net.c tools/sv2_share.c tools/sv2_sha256.c)
		target_link_libraries(sv2_pool_sim_sri PRIVATE sv2sri)
		target_compile_options(sv2_pool_sim_sri PRIVATE ${SV2_WARNINGS})

		add_executable(sv2_miner_sim_sri tools/sv2_miner_sim.c tools/sv2_tool_net.c tools/sv2_share.c tools/sv2_sha256.c)
		target_link_libraries(sv2_miner_sim_sri PRIVATE sv2sri Threads::Threads)
		target_compile_options(sv2_miner_sim_sri PRIVATE ${SV2_WARNINGS})

		if(SV2_BUILD_TESTS)
			# every pairing of the two backends over a real socket
			add_test(NAME end_to_end_sri COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/end_to_end.sh $<TARGET_FILE:sv2_pool_sim_sri> $<TARGET_FILE:sv2_miner_sim_sri>)
			add_test(NAME end_to_end_sri_pool_c_miner COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/end_to_end.sh $<TARGET_FILE:sv2_pool_sim_sri> $<TARGET_FILE:sv2_miner_sim>)
			add_test(NAME end_to_end_c_pool_sri_miner COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/end_to_end.sh $<TARGET_FILE:sv2_pool_sim> $<TARGET_FILE:sv2_miner_sim_sri>)
		endif()
	endif()

	if(SV2_BUILD_TESTS)
		# sv2.cc and libsv2_sri side by side in one binary: identical
		# encodings for every message, and handshakes and transport across
		add_executable(sri_backend_check tests/sri_backend_check.c)
		target_include_directories(sri_backend_check PRIVATE ${SRICAPI_INCLUDE_DIRS})
		target_link_directories(sri_backend_check PRIVATE ${SRICAPI_LIBRARY_DIRS})
		target_link_libraries(sri_backend_check PRIVATE sv2 ${SRICAPI_LIBRARIES} ${SRICAPI_LDFLAGS_OTHER})
		target_compile_options(sri_backend_check PRIVATE ${SV2_WARNINGS})
		add_test(NAME sri_backend_check COMMAND sri_backend_check)
	endif()
endif()
