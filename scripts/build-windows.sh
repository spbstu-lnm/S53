#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build-mingw}"
DIST_DIR="${DIST_DIR:-${ROOT_DIR}/dist}"
CXX="x86_64-w64-mingw32-g++"
STRIP="x86_64-w64-mingw32-strip"
OBJDUMP="x86_64-w64-mingw32-objdump"

for tool in cmake "${CXX}" "${STRIP}" "${OBJDUMP}" sha256sum install; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        printf 'Required tool not found: %s\n' "${tool}" >&2
        exit 1
    fi
done

# Check C++23 library support before configuring the whole project.
probe="$(mktemp --suffix=.cpp)"
trap 'rm -f "${probe}"' EXIT
cat > "${probe}" <<'CPP'
#include <expected>
int main() {
    const std::expected<int, int> value{42};
    return value.has_value() ? 0 : 1;
}
CPP
"${CXX}" -std=c++23 -fsyntax-only "${probe}"

cmake -S "${ROOT_DIR}/src" -B "${BUILD_DIR}" -DCMAKE_TOOLCHAIN_FILE="${ROOT_DIR}/cmake/toolchains/mingw-w64-x86_64.cmake" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DS53_STATIC_MINGW_RUNTIME=ON
cmake --build "${BUILD_DIR}" --parallel "${JOBS:-2}"

mkdir -p "${DIST_DIR}"
exe="${DIST_DIR}/s53_sender-windows-x86_64.exe"
install -m 755 "${BUILD_DIR}/s53_sender.exe" "${exe}"
"${STRIP}" --strip-all "${exe}"

"${OBJDUMP}" -f "${exe}" | grep -q 'pei-x86-64' || {
    printf 'The output is not an x86-64 Windows PE executable\n' >&2
    exit 1
}

sha256sum "${exe}" > "${DIST_DIR}/SHA256SUMS"
compiler_version="$("${CXX}" --version | head -n 1)"
printf 'Compiler: %s\n' "${compiler_version}" > "${DIST_DIR}/BUILD-INFO.txt"
printf 'Target: x86_64-w64-mingw32\nC++ standard: C++23\n' >> "${DIST_DIR}/BUILD-INFO.txt"
printf 'Built executable: %s\n' "${exe}"
cat "${DIST_DIR}/SHA256SUMS"
