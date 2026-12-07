# hitcon level5（ret2csu 原题）

本目录直接使用 ctf-wiki 示例的**原版程序**，二进制本身不做任何修改。

## 文件来源

| 文件 | 来源 |
| --- | --- |
| `level5` | https://github.com/ctf-wiki/ctf-challenges/tree/master/pwn/linux/user-mode/stackoverflow/ret2__libc_csu_init/hitcon-level5 |
| `level5.c` | 同上 |
| `libc.so.6` | 同上（Ubuntu GLIBC 2.23-0ubuntu9） |
| `ld-2.23.so` | Ubuntu 16.04 `libc6_2.23-0ubuntu9_amd64.deb` 中取出 |

`libc.so.6` 与 Ubuntu 16.04 包里的 `libc-2.23.so` 的 sha256 一致（`4cd1a422…`），
`ld-2.23.so` 与它是同一套 2.23-0ubuntu9。

## 校验

```text
16c4c3a872b2cf50dfead622fee7f2087fe5472882a8179dc67eda7b7c2e7ab6  level5
4cd1a422a9aafcdcb1931ac8c47336384554727f57a02c59806053a4693f1c71  libc.so.6
825857830bb36c499736fc37a058168156530f54e4dc7c6bace5d960d9fd0558  ld-2.23.so
```

## 运行

`level5` 的 `PT_INTERP` 指向 `/lib64/ld-linux-x86-64.so.2`。本机是 glibc 2.39，
直接用系统 loader 也能启动，但那样用的是系统 libc，偏移和原题不一致；要用原题的
2.23 libc，就显式指定配套 loader：

```bash
./ld-2.23.so --library-path . ./level5
# 或
bash run.sh
```

这样不修改原二进制的任何字节。另一种做法是 `patchelf --set-interpreter`，但那会改
写二进制，本目录不采用。

## 关键偏移

```text
溢出偏移         0x88
csu gadget1      0x40061a
csu gadget2      0x400600
main             0x400587
write@got        0x601018
read@got         0x601020
.bss             0x601040
libc 2.23        write = 0xf7280, execve = 0xcc770
```
