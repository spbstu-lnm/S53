#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build-mingw}"
DIST_DIR="${DIST_DIR:-${ROOT_DIR}/dist}"
CXX="x86_64-w64-mingw32-g++"
STRIP="x86_64-w64-mingw32-strip"
OBJDUMP="x86_64-w64-mingw32-objdump"
ZIP="zip"

for tool in cmake "${CXX}" "${STRIP}" "${OBJDUMP}" "${ZIP}" sha256sum install; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        printf 'Required tool not found: %s\n' "${tool}" >&2
        exit 1
    fi
done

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

cmake -S "${ROOT_DIR}/src" -B "${BUILD_DIR}" \
    -DCMAKE_TOOLCHAIN_FILE="${ROOT_DIR}/cmake/toolchains/mingw-w64-x86_64.cmake" \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_TESTING=OFF \
    -DS53_STATIC_MINGW_RUNTIME=ON
cmake --build "${BUILD_DIR}" --target s53_sender s53_detector --parallel "${JOBS:-2}"

mkdir -p "${DIST_DIR}"
sender_exe="${DIST_DIR}/s53_sender-windows-x86_64.exe"
detector_exe="${DIST_DIR}/s53_detector-windows-x86_64.exe"
archive="${DIST_DIR}/s53-windows-x86_64.zip"

install -m 755 "${BUILD_DIR}/s53_sender.exe" "${sender_exe}"
install -m 755 "${BUILD_DIR}/s53_detector.exe" "${detector_exe}"
"${STRIP}" --strip-all "${sender_exe}"
"${STRIP}" --strip-all "${detector_exe}"

verify_pe_x64() {
    local executable="$1"
    if ! "${OBJDUMP}" -f "${executable}" | grep -q 'pei-x86-64'; then
        printf 'The output is not an x86-64 Windows PE executable: %s\n' "${executable}" >&2
        exit 1
    fi
}

verify_pe_x64 "${sender_exe}"
verify_pe_x64 "${detector_exe}"

compiler_version="$("${CXX}" --version | head -n 1)"
{
    printf 'Compiler: %s\n' "${compiler_version}"
    printf 'Target: x86_64-w64-mingw32\n'
    printf 'C++ standard: C++23\n'
    printf 'MinGW runtime: statically linked\n'
    printf 'Executables:\n'
    printf '  s53_sender-windows-x86_64.exe\n'
    printf '  s53_detector-windows-x86_64.exe\n'
    printf 'Detector runtime dependency: Npcap (wpcap.dll), installed separately.\n'
    printf 'Detector firewall rule creation requires an elevated terminal.\n'
} > "${DIST_DIR}/BUILD-INFO.txt"

cat > "${DIST_DIR}/README.txt" <<'TXT'
S53 Windows x86-64 release bundle

Contents:
- s53_sender-windows-x86_64.exe: sends control or tunneled SMTP messages.
- s53_detector-windows-x86_64.exe: detects SMTP-based UDP tunneling and installs
  an outbound Windows Firewall rule for the selected SMTP server.
- BUILD-INFO.txt: compiler and build information.

Requirements:
- Windows 10/11 x64.
- Npcap installed. The detector loads wpcap.dll at runtime; Npcap is not bundled.
- Run the detector from an elevated PowerShell window so it can capture traffic
  and create the Windows Firewall rule.

Usage:

  .\s53_sender-windows-x86_64.exe control
  .\s53_sender-windows-x86_64.exe tunnel

List capture adapters:

  .\s53_detector-windows-x86_64.exe --list

Start the detector (adapter index is 1-based):

  .\s53_detector-windows-x86_64.exe <adapter-index> <target-smtp-ip> [syslog-udp-port=5514]
TXT

rm -f "${archive}"
"${ZIP}" -q -j "${archive}" \
    "${sender_exe}" \
    "${detector_exe}" \
    "${DIST_DIR}/BUILD-INFO.txt" \
    "${DIST_DIR}/README.txt"

(
    cd -- "${DIST_DIR}"
    sha256sum \
        "$(basename -- "${sender_exe}")" \
        "$(basename -- "${detector_exe}")" \
        "$(basename -- "${archive}")" > SHA256SUMS
)

printf 'Created Windows release bundle: %s\n' "${archive}"
printf 'Built executables:\n  %s\n  %s\n' "${sender_exe}" "${detector_exe}"
cat "${DIST_DIR}/SHA256SUMS"
