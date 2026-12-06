/* 复刻 ctf-wiki 示例（hitcon level5，老版 gcc）的 __libc_csu_init 代码形状。
 *
 * 为什么需要它：glibc 2.34 起把 __libc_csu_init/__libc_csu_fini 从运行库里删掉了，
 * 现代工具链编译出来的程序不再包含这对 gadget，所以按 wiki 那代 gcc 的指令序列
 * 手工重建一份，让靶场二进制拥有和示例一致的 gadget：
 *
 *   pop rbx ; pop rbp ; pop r12 ; pop r13 ; pop r14 ; pop r15 ; ret
 *   mov rdx, r13 ; mov rsi, r14 ; mov edi, r15d ; call qword [r12+rbx*8]
 *   add rbx, 1 ; cmp rbx, rbp ; jne ... ; add rsp, 8 ; pop ... ; ret
 *
 * 寄存器分配刻意与 wiki 一致：r12 是"被调函数槽"，r13→rdx、r14→rsi、r15d→edi，
 * 因此 wiki 上的 csu(rbx, rbp, r12, r13, r14, r15, last) 可以直接照搬。
 * 注意现代 gcc 的分配是 r14→rdx、r13→rsi、r12d→edi、call [r15+rbx*8]，
 * 两代编译器的参数顺序不同，不能混用。
 *
 * 指令编码与原版一致：
 *   5b 5d 41 5c 41 5d 41 5e 41 5f c3
 *   4c 89 ea 4c 89 f6 44 89 ff 41 ff 14 dc
 *
 * 函数语义也保持真实：按 (argc, argv, envp) 依次调用 __init_array 里的函数指针。
 */
    .text
    .globl  __libc_csu_init
    .type   __libc_csu_init, @function
__libc_csu_init:
    pushq   %r15
    pushq   %r14
    movl    %edi, %r15d                 /* argc  */
    pushq   %r13
    pushq   %r12
    leaq    __init_array_start(%rip), %r12
    pushq   %rbp
    leaq    __init_array_end(%rip), %rbp
    pushq   %rbx
    movq    %rsi, %r14                  /* argv  */
    movq    %rdx, %r13                  /* envp  */
    subq    %r12, %rbp
    subq    $8, %rsp
    sarq    $3, %rbp                    /* 数组元素个数 */
    call    _init
    testq   %rbp, %rbp
    jz      .Ldone
    xorl    %ebx, %ebx

.Lbody:                                 /* <- ret2csu 的 gadget 2 从这里开始 */
    movq    %r13, %rdx
    movq    %r14, %rsi
    movl    %r15d, %edi
    callq   *(%r12,%rbx,8)
    addq    $1, %rbx
    cmpq    %rbp, %rbx
    jne     .Lbody

.Ldone:
    addq    $8, %rsp
    popq    %rbx                        /* <- ret2csu 的 gadget 1 从这里开始 */
    popq    %rbp
    popq    %r12
    popq    %r13
    popq    %r14
    popq    %r15
    ret
    .size   __libc_csu_init, .-__libc_csu_init

    .section .note.GNU-stack,"",@progbits
