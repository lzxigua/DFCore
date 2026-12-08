/*
 * frame_tail.inc — DFCore 通用载荷框架（后半）
 *
 * 必须紧跟在 worker 代码之后。约定：
 *   frame_return        父进程走这里；子进程不要跳到这里（除非要退出）
 *   frame_first_inst_copy  原指令槽（运行时回填）
 *   跳回槽                横幅最后 4 字节（frame_end - 4）
 */

/* ── 返回路径：恢复现场 → 执行原指令 → 跳回 hook_off+4 ─────────── */
frame_return:
    ldr x30, [sp], #16
    ldp x28, x29, [sp], #16
    ldp x26, x27, [sp], #16
    ldp x8, x9, [sp], #16
    ldp x6, x7, [sp], #16
    ldp x4, x5, [sp], #16
    ldp x2, x3, [sp], #16
    ldp x0, x1, [sp], #16

/* 两个占位都必须是"没被覆盖也无害"的指令。
 * 之前用 0x14000000 (b .) 做跳回占位，注入器一旦写错位置，
 * 执行流原地自跳，把 system_server 整个钉死（实测 CPU 132%）。
 * NOP 的最坏情况只是少执行一条指令。 */
    .global frame_first_inst_copy
    .global frame_end
frame_first_inst_copy:
    .word   0xd503201f              /* NOP — 运行时替换为被覆盖的原指令 */
    .word   0xd503201f              /* NOP — 运行时替换为跳回 hook_off+4 的 b */
frame_end:
