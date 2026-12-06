#!/usr/bin/env bash
# 构建 ret2csu 靶场二进制（64 位、非 PIE、NX on、无 canary）。
set -euo pipefail
cd "$(dirname "$0")"

CC=${CC:-gcc}
$CC -no-pie -fno-stack-protector -O0 -o ret2csu vuln.c csu.S
echo "[build] $(pwd)/ret2csu"
