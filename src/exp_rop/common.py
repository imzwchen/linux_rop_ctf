"""实验 2A —— 基于栈溢出的 ROP 利用（Linux / i386）。

公共工具：定位 ret/ 下的目标二进制、启动进程、统一 pwntools 上下文，
以及 ret2shellcode 需要的「legacy 可执行映射副本」。
"""

from __future__ import annotations

import os
import struct
from pathlib import Path

from pwn import ELF, context, log, process

# 仓库根目录：src/exp_rop/common.py -> src/exp_rop -> src -> <repo>
REPO_ROOT = Path(__file__).resolve().parents[2]
RET_DIR = REPO_ROOT / "ret"
CACHE_DIR = REPO_ROOT / ".cache"

context.arch = "i386"
context.os = "linux"
context.log_level = os.environ.get("PWN_LOG", "info")

PT_GNU_STACK = 0x6474E551


def elf(name: str) -> ELF:
    """加载 ret/ 下的目标，用于取符号 / plt / got 地址。"""
    return ELF(str(RET_DIR / name), checksec=False)


def start(name: str, *args: str, path: Path | str | None = None) -> process:
    """启动目标进程；path 可指定替身二进制（如 legacy 副本）。"""
    binary = Path(path) if path is not None else RET_DIR / name
    return process([str(binary), *args])


def legacy_execstack_copy(name: str) -> Path:
    """生成一份去掉了 PT_GNU_STACK 的副本，模拟课件里的老式链接产物。

    背景：内核只有在 ELF「没有」PT_GNU_STACK 段时，才会为 32 位程序打开
    READ_IMPLIES_EXEC 兼容模式，把所有可读页映射成可执行；课件的 ret2shellcode
    正是依赖这一点，才能把 shellcode 写进 .bss 的 buf2 再跳过去执行。

    而 ret/ 下这份二进制带着 PT_GNU_STACK(RWE)：栈可执行，但数据段依旧是
    rw-p，直接跳到 buf2 会 SIGSEGV（详见 exp/ret2shellcode.py 的说明）。
    这里不改动原文件，只在 .cache/ 下生成一份等价的 legacy 副本用于演示。
    """
    src = RET_DIR / name
    data = bytearray(src.read_bytes())

    phoff, = struct.unpack_from("<I", data, 0x1C)     # e_phoff
    phentsize, phnum = struct.unpack_from("<HH", data, 0x2A)  # e_phentsize / e_phnum

    patched = False
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, = struct.unpack_from("<I", data, off)
        if p_type == PT_GNU_STACK:
            struct.pack_into("<I", data, off, 0)  # 改成 PT_NULL，等价于"没有该段"
            patched = True

    if not patched:
        return src

    CACHE_DIR.mkdir(exist_ok=True)
    dst = CACHE_DIR / f"{name}.legacy"
    dst.write_bytes(data)
    dst.chmod(0o755)
    log.info("legacy 副本：%s（原文件未改动）", dst)
    return dst


def finish(io, commands: list[str] | None = None) -> None:
    """拿到 shell 之后：给了命令就逐条执行并回显，否则进入交互模式。"""
    if not commands:
        io.interactive()
        return

    for command in commands:
        io.sendline(command.encode())
    io.sendline(b"exit")
    data = io.recvall(timeout=3) or b""
    print(data.decode(errors="replace"))
