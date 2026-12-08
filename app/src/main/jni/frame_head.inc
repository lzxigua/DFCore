/*
 * frame_head.inc — DFCore 通用载荷框架（前半：保存现场 / 自检 / 互斥 / fork）
 *
 * 结构：worker 内联在 fork 之后，用 cbnz 区分父子，不用 bl
 * （避免覆盖 x30、也不用额外栈帧）。
 *
 * 调用方约定：
 *   frame_mutex_file   互斥文件路径（每载荷一个，避免互相阻塞）
 *   worker 代码写在 frame_fork_done 之后
 *   frame_tail.inc 收尾（worker 结束 + 返回路径 + 原指令槽 + 跳回槽）
 */

frame_start:
    /* 保存现场：x0-x9, x26-x30（callee-saved 之外，内核不保证） */
    stp x0, x1, [sp, #-16]!
    stp x2, x3, [sp, #-16]!
    stp x4, x5, [sp, #-16]!
    stp x6, x7, [sp, #-16]!
    stp x8, x9, [sp, #-16]!
    stp x26, x27, [sp, #-16]!
    stp x28, x29, [sp, #-16]!
    str x30, [sp, #-16]!

    /* 自检：先 tid 后 uid。只有 init 主线程 tid==1，
     * 绝大多数命中在第一条就返回，热路径只付一次 syscall。 */
    mov     x8, SYS_gettid
    svc     0
    cmp     w0, 1
    bne     frame_return

    mov     x8, SYS_getuid
    svc     0
    cbnz    w0, frame_return

    /* 一次性互斥。
     *
     * 拿到 fd 之后立刻关掉：这里只需要"文件是否是新创建的"这个事实，
     * 不需要持有句柄。而这段代码跑在 init 的线程上，每次命中 hook 都
     * 漏一个 fd 的话，最终会把这个进程的 fd 表耗光。 */
    mov     x0, -100
    adr     x1, frame_mutex_file
    movl    x2, (O_CREAT|O_EXCL|O_CLOEXEC)
    mov     x3, xzr
    mov     x8, #SYS_openat
    svc     0
    tbnz    w0, #31, frame_return

    stp     x0, x8, [sp, #-16]!
    mov     x8, #SYS_close
    svc     0
    ldp     x0, x8, [sp], #16

    /* fork：父进程立刻回收现场、返回 init 事件循环。
     * init 主线程同时是 property_service，阻塞它会死锁。
     *
     * 只用 SIGCHLD，ctid 传 NULL。任何要求内核向用户内存写 tid 的
     * clone flag 都不能加：那个地址通常是临时栈槽，等内核真正写它
     * 的时候（子进程退出）早已被回收，等于往别人的栈上写字。 */
    mov     x8, SYS_clone
    mov     x0, SIGCHLD
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr

    svc     0

    /* clone 的三种结果：
     *   > 0  父进程，拿到子进程 pid，立即返回 init
     *   = 0  子进程，继续往下走
     *   < 0  失败
     *
     * 失败时互斥文件已经建出来了。就这么返回的话，文件会留到重启，
     * 之后每次命中 hook 都在 openat 拿到 EEXIST 直接退出 —— 一次瞬时
     * 的 fork 失败会变成整个 boot 的永久失效。relay 是长期驻留的东西，
     * 不能接受这种降级，所以失败时把标记删掉，让下一次 hook 还能重试。 */
    tbnz    w0, #31, frame_clone_failed
    cbnz    w0, frame_return

/* ── 子进程从这里继续，紧接 worker 代码 ───────────────────────────
 *
 * 注意顺序：这段清理代码必须放在子进程路径【之外】。之前把它写在
 * frame_return 和 frame_fork_done 之间，结果子进程（w0 == 0）会
 * 直接穿过它执行 unlinkat，把自己刚建的互斥文件删掉，然后 b 到
 * frame_return 一走了之 —— worker 从来没跑过，看起来就是"hook 装了
 * 但永不触发"。 */
    b       frame_fork_done

/* ── clone 失败：清掉互斥标记，恢复现场并返回 ─────────────────────
 * unlinkat(AT_FDCWD, frame_mutex_file, 0) 之后走正常返回路径，
 * 这样同一个 boot 里后续的 hook 还能再试一次。 */
frame_clone_failed:
    mov     x0, -100
    adr     x1, frame_mutex_file
    mov     x2, xzr
    mov     x8, #SYS_unlinkat
    svc     0
    b       frame_return

frame_fork_done:
