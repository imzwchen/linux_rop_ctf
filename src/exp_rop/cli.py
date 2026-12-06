"""命令行入口：`./run.sh <题目> [要在 shell 里执行的命令 ...]`。

    ./run.sh ret2text                 # 拿到 shell 后进入交互模式
    ./run.sh ret2text id whoami       # 拿到 shell 后自动执行，便于录屏 / 自测

ret2shellcode 默认使用 legacy 映射副本；`--raw` 直接打原始二进制（复现 SIGSEGV）。
"""

from __future__ import annotations

import argparse

from .exp import ret2libc1, ret2libc2, ret2libc3, ret2shellcode, ret2syscall, ret2text

EXPLOITS = {
    "ret2text": ret2text.main,
    "ret2shellcode": ret2shellcode.main,
    "ret2syscall": ret2syscall.main,
    "ret2libc1": ret2libc1.main,
    "ret2libc2": ret2libc2.main,
    "ret2libc3": ret2libc3.main,
}


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="exp-rop",
        description="实验 2A：栈溢出 / ROP 利用",
    )
    parser.add_argument("exploit", choices=sorted(EXPLOITS), help="要运行的题目")
    parser.add_argument("commands", nargs="*", help="拿到 shell 后自动执行的命令；留空则交互")
    parser.add_argument(
        "--raw",
        action="store_true",
        help="ret2shellcode：直接攻击原始二进制（本机 .bss 不可执行，会 SIGSEGV）",
    )
    # parse_intermixed_args 允许 "--raw" 出现在命令列表中间
    args = parser.parse_intermixed_args()

    runner = EXPLOITS[args.exploit]
    if args.exploit == "ret2shellcode":
        runner(args.commands or None, raw=args.raw)
    else:
        runner(args.commands or None)
