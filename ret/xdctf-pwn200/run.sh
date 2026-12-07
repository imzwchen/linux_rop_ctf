#!/usr/bin/env bash
# 用与原题配套的 glibc 2.23 loader + libc 运行 pwn200（不修改二进制）
set -euo pipefail
cd "$(dirname "$0")"
exec ./ld-2.23.so --library-path . ./main_partial_relro_32
