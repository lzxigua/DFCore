# DFCore 开发状态与陷阱记录

> 这份文件是给"未来的自己/下一个会话"看的。压缩上下文前写成，
> 因为里面每一条都是用变砖/死机换来的。

## 当前状态（2026-12-12）

DFCore v0.1 **已跑通并验证**：

    ESP 页缓存覆写 → libc++ code cave → init 域 relay → @dfi_init RPC

实测输出：

    inject: verified (jump-back 0x17fef89e, original 0xa9be7bfd)
    payload: ACTIVE (relay listening on @dfi_init)
    restore: done (hook removed, relay keeps running)
    /data/local/tmp/di getcon → u:r:init:s0

仓库 lzxigua/DFCore（DFRoot 的 GPLv2 fork），master 分支
HEAD = 9bbd59e。

## 结构

    app/src/main/jni/
      payload_relay.S      净室实现，720 字节
      payload.h            载荷 ABI（df_payload + df_inject/probe/revert）
      injector.c           通用注入器：两段写入、目标回退、cave 门限、写后校验
      exp.c                ESP 原语 + 载荷表
      elf_parser.c         符号解析 + code cave 发现
      frame_head.inc       框架前半：保存现场、tid/uid 自检、互斥、fork
      frame_tail.inc       框架后半：恢复现场、原指令槽、跳回槽
      include.inc          syscall 常量
      CMakeLists.txt       四个源文件，无自定义 target

## 载荷 ABI

frame_head / frame_tail 是共享的，每个载荷 = 数据段 + frame_head +
worker + frame_tail。注入器只认 df_payload 描述符，不认识具体载荷。

    entry_off        relay_start 相对 relay_data 的偏移
    saved_insn_off   frame_first_inst_copy 相对 relay_data 的偏移
    jmp_back_off     frame_end - 4 相对 relay_data 的偏移

## 目标库顺序

libc++.so 的 std::ostream::sentry 优先，libbase.so 的
LogMessage::~LogMessage 兜底。两者实测都能触发；不要因为"init 是
C 程序"就以为 sentry 不会被调用——实测会。

## 五个陷阱（全部真实发生）

### 1. 跳回槽必须按符号定位，不能按"载荷末尾"

worker 代码排在 frame 之后，所以 padded-4 落在 worker 中间。当时
跳回指令被写进了 worker，而真正的槽还留着占位符。

→ 现在 jmp_back_off 由 frame_end 计算。

### 2. 占位符必须是 NOP，不能是 b .

占位符 0x14000000（b .）在覆盖失败时会原地自跳，任何调用被 hook
函数的进程瞬间钉死。实测 system_server 打到 132% CPU，UI 冻结。

→ 两个槽都发 NOP（0xd503201f），最坏情况只是少执行一条指令。

### 3. 抽象 socket 地址必须显式写前导 NUL

sockaddr_un 抽象地址 = family(2) + sun_path[0]=NUL + 名字。
之前以为 .short 1 的高字节就是那个 NUL，实际字节是 01 00 64 66
("dfi_init" 的 d)，内核当成文件系统路径，bind 失败。

→ 失败完全静默：无 AVC、无崩溃，只有 ECONNREFUSED。

### 4. revert 不能覆写 cave

cave 里装的是正在跑的 worker。把 cave 恢复成 libc++ 原始内容等于
在 worker 脚下抽地板：accept 返回后取下一条指令即 SIGSEGV，监听
socket 随进程消失。

→ 只恢复 hook 点 16 字节。cave 留着，hook 撤销后它不可达。

### 5. 汇编里标签位置就是控制流

加了一个 clone 失败清理块，放在 frame_return 和 frame_fork_done
之间：

    tbnz w0, #31, frame_clone_failed   ; 失败
    cbnz w0, frame_return              ; 父进程
    frame_clone_failed:                ; ← 子进程会穿过这里！
        unlinkat(...)
        b frame_return

子进程（w0 == 0）穿过清理块，删掉刚建的互斥文件然后 b 走 ——
worker 从未执行。现象是注入完美、校验通过、然后永远等不到触发。

→ 子进程必须显式 b 跳过清理块。

第 2 条和第 5 条是同一类错误：C 的块作用域直觉套到汇编上。
汇编里 fall-through 不是免费的。

## 构建

CI 只构建 APK，不编 LKM。分支 master（不是 main）。
签名可选：无 keystore 时 signingConfigs 不创建，release 回退 debug。

注意：fork 仓库的 push 不自动触发 CI，需要 workflow_dispatch 手动跑。

## 已知限制

- cave 不还原，页缓存里的 dirty page 驻留到重启。这是有意为之，
  见陷阱 4。
- --revert 明确报错：恢复状态只存在于注入进程内存里，跨进程无从
  得知要写回什么。
- SU Manager spinner 和相关设置项是死代码（hasKsud 恒真，
  mValidSuManagerPos 不参与判断，bootstrap.c 已删）。
- README 仍是 DFRoot 原文，未按 DFCore 改写。

## setprop 载荷（下一步）

需求：注入后让 init 以 uid 0 执行 setprop，成功后**完全恢复
hook 入口和 cave**（因为它是一次性的，不像 relay 要常驻）。

验证方式（用户实测）：Termux 里 getprop 就能读到，说明 App 侧
用 SystemProperties 反射即可验证，不需要 adb。

    成功判据 = 属性值正确  AND  互斥标记文件存在

结构：独立文件 payload_setprop.S，数据段 + frame_head + worker +
frame_tail。worker 连接 /dev/socket/property_service，发
PROP_MSG_SETPROP 报文（cmd(4) + name[32] + value[92] = 128 字节），
等 "SUCCESS"，建标记，exit。

因为 worker 会 exit，App 检测到标记后可以安全地调用完整 revert
（入口 + cave 都恢复）。

property_service 协议来自 AOSP init/property_service.cpp，是公开
接口。
