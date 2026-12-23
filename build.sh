#!/usr/bin/env bash
# Linux / macOS build for the protocol engines, CLI tools and tests.
# (The Mini-Wireshark GUI is Win32-only: build it on Windows with build_all.ps1.)
#
#   ./build.sh          build everything into build/
#   ./build.sh test     build, then run every test suite
#   ./build.sh asan     same as test, compiled with AddressSanitizer + UBSan
#   ./build.sh fuzz     build the coverage-guided parser fuzzer (ASan + UBSan)
#                       and run it: FUZZ_ITERATIONS=200000 FUZZ_SEED=7 ./build.sh fuzz
set -euo pipefail
cd "$(dirname "$0")"

MODE="${1:-build}"
CXX="${CXX:-g++}"
BUILD_DIR="build"
mkdir -p "$BUILD_DIR"

FLAGS=(-std=c++17 -Wall -Wextra -Wpedantic -Werror -Iinclude -pthread)
SAN=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
     -Wno-maybe-uninitialized)  # libstdc++ <regex> false positive under sanitizers

TESTS=(phase1_test phase2_test phase3_test phase4_test phase5_test phase6_security_test)
TOOLS=(
    bootp_server_main:bootp_server
    bootp_relay_main:bootp_relay
    bootp_client_main:bootp_client
    dns_server_main:dns_server
    dns_client_main:dns_client
    node_client_main:node_client
    sniffer_cli_main:sniffer_cli
)

build_target() {  # src_name out_name extra_flags...
    local src="$1" out="$2"; shift 2
    echo "Building $out..."
    "$CXX" "${FLAGS[@]}" "$@" "src/$src.cpp" -o "$BUILD_DIR/$out"
}

run_tests() {
    local failed=0
    for t in "${TESTS[@]}"; do
        echo "=== $t ==="
        if ! "./$BUILD_DIR/$t"; then echo "*** $t FAILED"; failed=1; fi
    done
    return $failed
}

case "$MODE" in
    build|test|asan)
        extra=()
        [[ "$MODE" == asan ]] && extra=("${SAN[@]}")
        for t in "${TESTS[@]}"; do build_target "$t" "$t" "${extra[@]}"; done
        for e in "${TOOLS[@]}"; do build_target "${e%%:*}" "${e##*:}" "${extra[@]}"; done
        [[ "$MODE" == build ]] || run_tests
        ;;
    fuzz)
        build_target fuzz_parsers fuzz_parsers "${SAN[@]}" -fsanitize-coverage=trace-pc -DMERIDIAN_COVERAGE
        "./$BUILD_DIR/fuzz_parsers" --iterations "${FUZZ_ITERATIONS:-100000}" --seed "${FUZZ_SEED:-1}" \
            --out "$BUILD_DIR/fuzz-findings"
        ;;
    *)
        echo "usage: $0 [build|test|asan|fuzz]" >&2
        exit 2
        ;;
esac
