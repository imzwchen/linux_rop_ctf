# 2015-XDCTF-pwn200（ret2dlresolve 原题）

本目录直接使用 ctf-wiki 高级 ROP · ret2dlresolve 一节的原题程序
`main_partial_relro_32`，二进制不做任何修改；配套使用 glibc 2.23 的
loader + libc 运行。

## 文件来源

| 文件 | 来源 |
| --- | --- |
| `main_partial_relro_32` | https://github.com/ctf-wiki/ctf-challenges/tree/master/pwn/linux/user-mode/stackoverflow/ret2dlresolve/2015-xdctf-pwn200/32/partial-relro |
| `main.c` | https://github.com/ctf-wiki/ctf-challenges/tree/master/pwn/linux/user-mode/stackoverflow/ret2dlresolve/2015-xdctf-pwn200 |
| `libc.so.6` | Ubuntu 16.04 i386 `libc6_2.23-0ubuntu9_i386.deb` 中的 `libc-2.23.so` |
| `ld-2.23.so` | 同一个 `libc6_2.23-0ubuntu9_i386.deb` 中的 `ld-2.23.so` |

原题目录里还带了一个 `ld-linux.so.2`；这里改用与 `libc.so.6` 同版本的
`ld-2.23.so`，保证 loader 和 libc 严格配套。

## 校验

```text
2c03c67daa4d9059640193f0fb90076f688a40139c2aa098d15715f471aa849a  main_partial_relro_32
f1012224a368beda8b2fe1bb259284ffde0b2ebdc4c6ecb4dbbc8e19210bf4cf  libc.so.6
ee3789a33c7fbff76ac55a4376ec567ecbf7b681e303799c4f8d0119ee0b4cfe  ld-2.23.so
```

## 运行

`main_partial_relro_32` 的 `PT_INTERP` 是 `/lib/ld-linux.so.2`。本机是
glibc 2.39，直接用系统 loader 也能启动，但那就不是原题的 2.23 libc 了；
要跟随原题环境，就显式使用配套 loader：

```bash
# 在仓库根目录：
bash ret/xdctf-pwn200/run.sh

# 或手动进入本目录：
cd ret/xdctf-pwn200
./ld-2.23.so --library-path . ./main_partial_relro_32
```

这样不修改原二进制。另一种做法是 `patchelf --set-interpreter`，但会改写
二进制，本目录不采用。

## 关键偏移

```text
溢出偏移          0x70（112）
plt0              0x8048370
.rel.plt          0x8048324
.dynsym           0x80481cc
.dynstr           0x804826c
DT_VERSYM         0x80482d8
read@plt          0x8048390
leave; ret        0x8048465
.bss              0x804a028
伪造结构基址      0x804a828（.bss + 0x800）
versym 槽         0x80487c6 = 0
```

保护状态：Partial RELRO、No canary、NX enabled、No PIE（0x8048000）。
