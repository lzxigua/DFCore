/*
 * payload.h — DFCore 抽象载荷接口
 *
 * 一个"载荷"(payload) 是一段位置无关的 ARM64 代码 + 数据，由注入器
 * 覆写到目标 .so 的 code cave 中，并在 init 的主线程上被触发执行。
 *
 * 载荷的结构由 frame.S 固定：
 *
 *      [ payload 起始 ]
 *        数据段:  mutex_file 字符串、参数槽
 *        代码段:  frame_start ... (现场保存 / 自检 / 互斥 / clone)
 *                 bl payload_worker   <-- 具体载荷实现这里
 *                 exit
 *               return: 恢复现场
 *               first_inst_copy: 被覆盖的原始指令 + 跳回
 *
 * 注入器不关心 worker 做什么，只通过下面的描述符定位各段。
 */
#ifndef DFCORE_PAYLOAD_H
#define DFCORE_PAYLOAD_H

#include <stdint.h>

/* 注入结果码 —— 调用方据此决定换载荷还是换目标库 */
#define DF_OK              0   /* 注入成功 */
#define DF_ERR_NO_SYMBOL   1   /* 找不到 hook 符号 / 找不到 code cave（尚未写入） */
#define DF_ERR_IO          2   /* 文件读写或 CBC 写入失败（可能已部分写入） */
#define DF_ERR_TOO_LARGE   3   /* 载荷超过可用 cave 大小（尚未写入） */
#define DF_ERR_ARGS        4   /* 载荷描述符不合法 */

struct df_payload {
    const char *name;          /* 诊断用，例如 "relay" */

    const uint8_t *data;       /* 载荷镜像起始 */
    uint32_t len;              /* 镜像总长度（未 16 字节对齐） */

    uint32_t entry_off;        /* 代码入口相对 data 的偏移（frame_start） */
    uint32_t saved_insn_off;   /* 原指令备份槽相对 data 的偏移 */
    uint32_t jmp_back_off;     /* 跳回槽相对 data 的偏移（frame_end - 4） */
    uint32_t arg_off;          /* 参数槽相对 data 的偏移，0 表示无 */
    uint32_t arg_max;          /* 参数槽容量 */

    /* 可选：注入前把这段字节写进参数槽（例如目标路径） */
    const char *arg_data;
    uint32_t arg_len;
};

/* 注入器对外接口 */
struct df_inject_result {
    const char *lib;           /* 实际命中的目标库路径 */
    uint64_t hook_off;         /* 被 hook 的函数文件偏移 */
    uint64_t cave_off;         /* 载荷落下位置的文件偏移 */
    uint32_t cave_size;        /* 该位置可用的 cave 大小（注入前测得） */
    uint32_t payload_padded;   /* 载荷补齐后的长度 */
};

/*
 * 尝试把一个载荷注入到 libc++.so，失败则回退 libbase.so。
 *
 * 尝试顺序：
 *   1. /system/lib64/libc++.so  : std::ostream::sentry 构造
 *   2. /system/lib64/libbase.so : android::base::LogMessage 析构
 *
 * 返回 DF_OK 时 *out 被填充，并且控制权已交给载荷（载荷会在 init 的
 * 下一次日志调用时自行 fork 出 worker，父线程立即返回）。
 *
 * 返回 DF_ERR_NO_SYMBOL 表示两个库都没找到可用的落点——设备不受支持。
 */
int df_inject(const struct df_payload *p, struct df_inject_result *out);

/* 撤销上一次注入（恢复 trampoline 与原指令） */
void df_revert(void);

/* 只测量、不写入：报告每个候选库的可用 cave 大小，便于选择载荷 */
struct df_cave_info {
    const char *lib;
    int         found;         /* 是否找到符号 */
    uint32_t    cave_size;     /* 可用 cave 字节数，0 表示放不下最小载荷 */
    uint64_t    cave_off;
    uint64_t    hook_off;
};
int df_probe(struct df_cave_info *out, int max);

#endif /* DFCORE_PAYLOAD_H */
