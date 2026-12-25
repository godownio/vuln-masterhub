---
id: mobile-android-native-return-indirect-jump-unicorn-patch
title: Android native 基于返回地址的间接跳转还原：BinaryNinja 定位跳板 + Unicorn 模拟计算目标并 patch 为相对 b
type: scenario
domain: mobile
path: mobile/android
technique: native-return-address-indirect-jump-unicorn-patch
tags:
- android
- native
- reverse
- obfuscation
- indirect-jump
- unicorn
- binaryninja
- arm64
- patch
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1071
  verified_at: '2026-12-11T18:07:11+08:00'
  notes: '已通读全文并核对全部9张图片：图03 IDA 中 bl sub_25D44 后 JUMPOUT(0x249C8) 爆红、图04 跳转函数汇编与 LLIL（ldr w0,[x30,w0,uxtw #2]; add x30,x30,w0; ldp; ret）、图05 跳板 mov x0,#3; b 0x249c4; bl sub_25d44、图06 inline 常量传播 {&data_249d4} 与 ConstantPointerValue 0x24a58、图08 patch 后 0x249bc 跳向 0x24a58 恢复、图09 遗留 br x8；卡片与原文一致。已修正：一句话结论中“从其后一条指令起/计算出 x30 之前”改为“从其前一条指令（x0 赋索引）起、在算出 x30 之后（0x25d50 处）停下”（原文脚本为 emu_start(i-0x4, 0x25d50)）；跳板结构表述改为“该 b 本身即跳板（跳进 bl 调用点）”。原文关于 B 指令 +8 预取的说明属原文表述，卡片沿用其 b {target-i} 汇编实践，未改代码。脚本未本机复跑。'
url: /docs/mobile/android/mobile-android-native-return-indirect-jump-unicorn-patch/
draft: false
kb_aliases:
- 基于 ret 的间接跳转
- x30 跳转混淆
- 间接跳转还原
- 跳板 patch
- libmtguard 控制流混淆
- BinaryNinja 去混淆
---

## 一句话结论

样本把分支目标藏进以 x30（bl 写入的返回地址）为基址的查找表：统一跳转函数先从 `[x30 + idx*4]` 取偏移加到 x30，再 `ret` 跳走；分析时先收集跳转函数（示例 `sub_25d44`）的 bl 调用点、再收集调用点前的 `b` 跳板，对每个跳板从其前一条指令（给 x0 赋索引）起用 Unicorn 模拟，在跳转函数算出 x30 之后（示例 0x25d50 处）停下读出真实目标，用 Binary Ninja 汇编成相对 `b` 并回写跳板，即可消除 IDA/BN 中的 JUMPOUT 爆红、恢复执行流。

## 原理

- **跳转函数语义**（BN Low Level IL 可直接读出）：`sub_25d44` 保存 x0/x1 后执行 `w0 = [x30 + (w0 << 2)]`、`x30 = x30 + w0`，再恢复寄存器 `ret`。即跳转目标 = 进入函数时的 x30 + 表中第 w0 项偏移。x30 由调用它的 `bl` 写入（= bl 下一条指令地址），w0 是调用前设置的索引，因此目标对每组（bl 站点, 索引）固定。
- **为什么静态工具爆红**：编译器/分析器看不到 `bl` 之后真实去向，IDA 在 `bl sub_25d44` 下一条指令显示 `JUMPOUT(...)`/爆红；CFG 被切断，伪代码无法正常展开。
- **跳板结构**：每个使用点形如 `mov x0, #idx; b <bl 调用点>; ...; bl sub_25d44`，其中这条 `b` 本身就是跳板（跳进 bl 调用点）。攻击面就是这些跳板：把该 `b` 改成 `b 真实目标`，控制流即被静态化。
- **用 BN 内联辅助验证**：对 JNI_OnLoad 做 inline 后，Low Level IL 会传播常量：`x30 = &data_249c8`、`w0 = 3`，加表项后可直接看到 `ConstantPointerValue: 0x24a58`，与模拟结果互相印证。
- **为什么用模拟而不是手算**：表项在 .rodata（可能加密/分散），x0 索引由前一条指令设置，人工逐点算易错；Unicorn 直接执行“赋值 x0 → b → bl → 计算 → ret 前”的片段，天然处理所有算术与内存读取。
- **相对跳转坑**：patch 用的是 B 指令（相对跳转），编码与指令自身地址相关（目标 = 执行时 PC + imm*4，PC 有 +8 预取），不能把绝对目标直接当立即数；脚本按 `b {target - i}` 交给 BN 汇编器生成指令后回写。
- **覆盖面坑**：BN 是惰性分析，第一次 `get_code_refs` 可能漏掉尚未反编译的调用点；需要反复运行脚本直到没有新的可 patch 地址。xref 中还混有 `br xN` 型引用（另一层混淆），用反汇编前缀 `b ` 过滤，避免模拟起点错误报错。

## 触发条件

- ARM64 native 库存在统一“计算跳转”函数：目标 = 返回地址 x30 + 查找表偏移，最后 `ret`；
- 使用点前存在 `b` 跳板与给 x0 赋索引的指令（这是本类混淆的生成模式）；
- 有 Binary Ninja + Unicorn 环境；样本可正常加载并完成基础分析；
- 剩余 `br 寄存器` 型间接跳转需另行处理（本手法只覆盖 x30 查表型）。

## 利用步骤

1. 在 BN 中查看跳转函数的 Low Level IL，确认公式为 `x30 = x30 + [x30 + idx*4]` 后 `ret`。
2. `refs = bv.get_code_refs(jump_func)` 得 bl 调用点；再对每个调用点 `bv.get_code_refs(site)` 得引用它的跳板地址，去重。
3. 对每个跳板 i：若反汇编前缀是 `b `（排除 `br`），从 `i - 4`（赋值 x0 的指令）开始 `uc.emu_start(i - 0x4, jump_func_end)`（示例终点 0x25d50，即 `ret` 前），x0/x30 先清零。
4. 读取模拟后的 x30（真实目标），`opcode = bv.arch.assemble(f"b {hex(x30 - i)}", addr=i)` 生成相对分支，`bv.write(i, opcode)` 回写。
5. 重新分析后检查原跳板是否变成指向真实目标的直接 `b`；用 BN inline/IL 常量传播抽查计算结果（示例 0x24a58）。
6. 反复执行步骤 2-5，直到没有新的跳板被 patch；最终 IDA 中仅剩 `br xN` 型爆红（留待下一手法）。

## PoC

```python
def deindbr(bv, uc):
    # 1) 跳转函数的 bl 调用点
    ref_table = [r.address for r in bv.get_code_refs(0x25d44)]
    # 2) 每个调用点的引用（跳板 b 指令地址），去重
    xref_table = []
    for xref in ref_table:
        for i in bv.get_code_refs(xref):
            if i.address not in xref_table:
                xref_table.append(i.address)
    # 3) 对每个 b 跳板模拟并 patch 成直接分支
    for i in xref_table:
        if bv.get_disassembly(i)[0:2] == 'b ':
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_X30, 0)
            try:
                uc.emu_start(i - 0x4, 0x25d50)   # 从赋值 x0 前开始，跑到 ret 前
                x30 = uc.reg_read(UC_ARM64_REG_X30)   # 真实跳转目标
                opcode = bv.arch.assemble(f"b {hex(x30 - i)}", addr=i)
                bv.write(i, opcode)               # 跳板改为 b 真实目标
            except Exception:
                print(f"Error at {hex(i)}")       # 混入的 br 型引用会在这里报错
```

```text
# 修复前：JNI_OnLoad -> bl sub_25d44 -> JUMPOUT(0x249C8)
# 修复后：跳板 b 0x249c4 被改写为 b 0x24a58，BN 伪代码恢复为普通函数体
```

## 变体与关联

- 同一跳转函数的入口用法：`mov x0,#idx; b trampoline; bl sub_25d44`；除 x30 查表外还有 `br xN`/寄存器型间接跳转（本样本下一层混淆），需用常量传播或模拟求 xN 后同样 patch。
- 模拟脚本与内存映射脚手架同 [[mobile-android-native-xor-string-unicorn-emulation-bn-patch]]（先做字符串解密再做跳转修复，分析体验更好）。
- OLLVM 控制流平坦化/间接跳转的静态还原思路可对照 [[code-analysis-reverse-obfuscation-ollvm-deflat-bss-opaque-predicate-d810]]（桌面侧 deflat/d810 路线）。
- 关联：[[mobile-android-jni-native-unicorn-emulation-constant-extraction]]（Unicorn 直接调用 native 函数）。

## 检测与防御

- 这是分析侧技术；对应防护：跳转表运行时生成/加密、索引与返回地址绑定校验、`br` 寄存器与派发器多层嵌套、反调试与完整性校验。
- 分析侧边界：若跳转目标依赖运行时状态（JNI 参数、环境检测），静态模拟无法得到正确 x30，需要 Frida/unidbg 动态 trace。
