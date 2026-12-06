#!/usr/bin/env bash
# 实验 2A exploit 启动器。
#
#   ./run.sh ret2text              交互模式，拿到 shell 直接操作
#   ./run.sh ret2text id whoami    自动执行命令并回显（录屏 / 自测用）
#
# 直接调用 .venv 里的 python 并手动设置 PYTHONPATH，
# 避免 `uv run` 按 pyproject 重新同步环境把 pwntools 卸掉。
set -euo pipefail
cd "$(dirname "$0")"
PYTHONPATH=src exec .venv/bin/python -m exp_rop "$@"
