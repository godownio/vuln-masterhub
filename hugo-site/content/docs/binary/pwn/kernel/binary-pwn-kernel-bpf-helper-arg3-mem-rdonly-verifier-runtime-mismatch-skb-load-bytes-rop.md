---
id: binary-pwn-kernel-bpf-helper-arg3-mem-rdonly-verifier-runtime-mismatch-skb-load-bytes-rop
title: 自定义 BPF helper 的 arg3 误标 MEM_RDONLY：验证器把只读 map 值当常量跟踪而 helper 实际写入，寄存器值与验证器认知脱钩后用 bpf_skb_load_bytes 栈溢出 ROP
type: scenario
domain: binary
path: binary/pwn/kernel
technique: bpf-helper-arg-mem-rdonly-verifier-runtime-mismatch
tags:
- linux-kernel
- ebpf
- bpf-verifier
- type-confusion
- stack-overflow
- rop
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:09:36+08:00'
  notes: 已对照原文 Pwn/beebee 节核对：helper proto arg3 误标 MEM_RDONLY、check_mem_access 中 bpf_map_is_rdonly+bpf_map_direct_read 常量传播、BPF_F_RDONLY_PROG+MAP_FREEZE、两次 load 价差、skb_load_bytes 栈溢出与 commit_creds ROP 均与原文代码一致；已修正 原理 中控制值公式为 2025^buf（buf=2025^0x80 -> 0x80）。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-bpf-helper-arg3-mem-rdonly-verifier-runtime-mismatch-skb-load-bytes-rop/
draft: false
kb_aliases:
- beebee
- BPF helper MEM_RDONLY 类型混淆
- 只读 map 可写绕过
- 验证器寄存器值不一致
- bpf_skb_load_bytes 栈溢出
---

## 一句话结论

内核题新增的 `bpf_chal_xor` helper 把 `arg3_type` 误标为 `ARG_PTR_TO_FIXED_SIZE_MEM | MEM_UNINIT | MEM_ALIGNED | MEM_RDONLY`，含 `MEM_RDONLY` 使验证器把“对只读 map 元素的 load”当作已知常量做常量传播（`bpf_map_direct_read` 后 `__mark_reg_known`），但该 helper 实际会向 arg3 指向的 map 元素写入——验证器跟踪的寄存器值与 map 运行时真实值就此脱钩；程序从同一只读（frozen）map 先后两次 load，第二次载入的“小常量”在运行时变成攻击者控制的大数，作为 `bpf_skb_load_bytes(ctx, 0, stack, size)` 的 size 参数造成 BPF 栈溢出，ROP `commit_creds(&init_cred)` 提权。

## 原理

- **错误 proto**：`bpf_chal_xor(const char *buf, size_t buf_len, s64 *res)` 在 `arg3_type` 里带了 `MEM_RDONLY`。验证器据此认为该指针只读，于是 `check_mem_access()` 中：
  ```c
  if (tnum_is_const(reg->var_off) && bpf_map_is_rdonly(map) &&
      map->ops->map_direct_value_addr) {
      bpf_map_direct_read(map, map_off, size, &val, is_ldsx);
      regs[value_regno].type = SCALAR_VALUE;
      __mark_reg_known(&regs[value_regno], val);
  }
  ```
  对只读 map 的 load 直接读出常量并标记为已知标量——验证器此后用这个常量做边界推断。
- **helper 实际可写**：`MEM_RDONLY` 只影响验证器语义，helper 内部 `*res = _res` 照常写内存；把 `res` 指向 frozen 只读 map 的 value（`map_lookup_elem` 得到），map 内容被改。
- **两次 load 的价差**：程序先 `LDX R6 = *(map_value)`（验证器记为常量 1），再调 helper 改写该值（helper 计算 `2025 ^ buf`，buf=2025^0x80 时把 map value 改为 0x80），随后第二次 `LDX R4 = *(map_value)` 载入的运行时值已是攻击者控制的大数；由于 map 仍是 `bpf_map_is_rdonly`，验证器再次将其“常量传播”为已知小值（或沿第一次跟踪），对 `R4` 的边界判断失真。
- **升级为栈溢出**：`bpf_skb_load_bytes(ctx, offset, to, len)` 的 `len= R4` 在验证器眼里是很小的常量 → 通过栈边界检查；运行时的 `R4` 为大值 → 写穿 BPF 栈帧，覆盖返回地址。用 `BPF_PROG_TEST_RUN` 触发（ctx_in/data_in 提供 ROP 用的 `__sk_buff` 与数据），ROP 链 `pop rdi; ret` → `&init_cred` → `commit_creds` → `vfork`。
- 关闭 KASLR 时地址固定（题目环境）；开启 KASLR 需先泄地址。

## 触发条件

- 内核提供自定义 BPF helper，其 `bpf_func_proto` 的 arg 类型把可写指针误标为 `MEM_RDONLY`（或反之），且 helper 实际写入该参数。
- 存在可用 `BPF_F_RDONLY_PROG` + `BPF_MAP_FREEZE` 冻结的 map（冻结后验证器视为只读、常量传播生效）。
- 程序能把同一 map 值先 load 作常量、经 helper 改写、再 load 作为大小/索引等敏感参数。
- 有能装载 SOCKET_FILTER 类 BPF 程序并 `BPF_PROG_TEST_RUN` 的权限（unprivileged 或特权，按目标内核配置）。

## 利用步骤

1. 创建 `BPF_MAP_TYPE_ARRAY`（key 4 字节、value 8 字节、max_entries 1）并置 `BPF_F_RDONLY_PROG`，写入初始值后 `BPF_MAP_FREEZE`。
2. 编写 BPF 程序：`map_lookup_elem` 取 value 指针 R7；`R6 = *(u64*)R7`（验证器常量）；构造栈上 buf= `2025 ^ 目标值`，调用存在缺陷的 helper `(buf, 8, R7)` 改写 map value。
3. 再次 `R4 = *(u64*)R7` 并从 ctx 调 `bpf_skb_load_bytes`，size 用 R4（验证器按小常量放行）。
4. 用 `BPF_PROG_LOAD` 装载，`BPF_PROG_TEST_RUN` 传入构造的 data_buf（内含 ROP 链偏移）与 ctx（`__sk_buff`），触发栈溢出执行 ROP。
5. `commit_creds(&init_cred)` 后检查 `getuid()==0` 读 flag；保持进程不退出避免崩溃。

## PoC

```c
// 关键指令序列（R7 = 冻结只读 map 的 value 指针）
BPF_LDX_MEM(BPF_DW, BPF_REG_6, BPF_REG_7, 0);           // 验证器: 已知常量
BPF_ST_MEM(BPF_W, BPF_REG_10, -0x18, 2025 ^ 0x80);      // buf
BPF_MOV64_REG(BPF_REG_2, ... 8);
BPF_RAW_INSN(BPF_JMP|BPF_CALL,0,0,0, BPF_FUNC_chal_xor); // 实际改写 map
BPF_LDX_MEM(BPF_DW, BPF_REG_4, BPF_REG_7, 0);           // 运行时已是攻击者值
BPF_RAW_INSN(BPF_JMP|BPF_CALL,0,0,0, BPF_FUNC_skb_load_bytes); // len=R4 栈溢出
// ROP: pop rdi; ret / &init_cred / commit_creds / vfork
```

## 变体与关联

- 同类：任何“验证器类型标注与实际助手指针使用不一致”的 helper 都可构造寄存器跟踪脱钩（MEM_RDONLY 误标、size 参数与实际写入长度不符、ARG_CONST_SIZE 语义错误）。
- 只读 map 常量传播机制本身见内核 `check_mem_access/bpf_map_direct_read`；本卡是利用“验证器常量 ≠ 运行时值”的入口。
- 边界：原文为 CTF 题（自加 helper），真实内核需存在类似 bug 的 helper 才有对应面；ROP 依赖 KASLR 关闭或先泄漏。

## 检测与防御

- 审计自定义 BPF helper 的 `bpf_func_proto`：写入型指针绝不能标 `MEM_RDONLY`；对 `ARG_PTR_TO_FIXED_SIZE_MEM` 核对 `MEM_UNINIT/MEM_ALIGNED` 语义与实现一致。
- 内核侧：验证器对“只读 map 经 helper 调用后”的寄存器常量标记应失效（helper 可能写内存）；对 `bpf_skb_load_bytes` 等长度参数强制运行时复核。
- 检测：加载非常规 helper 组合、对冻结 map 写入后被再次 load 作 length 的 BPF 程序；`BPF_PROG_TEST_RUN` 异常栈回溯。
