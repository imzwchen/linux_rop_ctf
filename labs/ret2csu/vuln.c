/* ret2csu 靶场（自建）
 *
 * 这是一道 64 位栈溢出题：main -> vuln，vuln 里 read(0, buf, 0x200) 没有长度检查。
 * 防护：非 PIE、NX on、无 canary、Partial RELRO（GOT 可写）。
 *
 * 64 位下函数参数走 rdi/rsi/rdx 寄存器，而这支程序里没有 pop rdi 之类的 gadget，
 * 只有 __libc_csu_init 末尾那对"万能 gadget"能一次性设置 rdx/rsi/edi 并调用
 * [r15+rbx*8]，这就是 ret2csu 的用武之地。
 */
#include <stdio.h>
#include <unistd.h>

static void init(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);
}

static void vuln(void) {
    char buf[0x40];
    write(1, "ret2csu: ", 9);
    read(0, buf, 0x200);
}

int main(void) {
    init();
    puts("=== ret2csu lab ===");
    vuln();
    return 0;
}
