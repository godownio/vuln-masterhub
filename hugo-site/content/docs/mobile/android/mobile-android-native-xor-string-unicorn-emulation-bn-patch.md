---
id: mobile-android-native-xor-string-unicorn-emulation-bn-patch
title: Android native .so 字符串异或加密批量还原：BinaryNinja 枚举解密函数引用 + Unicorn 模拟执行并回写明文
type: scenario
domain: mobile
path: mobile/android
technique: native-xor-string-unicorn-emulation-bn-patch
tags:
- android
- native
- reverse
- unicorn
- binaryninja
- emulation
- string-obfuscation
- arm64
- deobfuscation
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1071
  verified_at: '2026-12-11T18:07:09+08:00'
  notes: 已通读全文并核对全部9张图片：图01 sub_25d14(out,enc,key,len) 调用形态、图02 批量解密后明文（android/util/Base64、decode、getInstance 等）、图04 sub_25d44 LLIL、图05 JNI_OnLoad mov x0,#3;b 0x249c4;bl sub_25d44、图06 inline 后 ConstantPointerValue 0x24a58、图07 br 型引用报错、图08 patch 后伪代码恢复、图09 遗留 br x8；卡片与原文一致。已修正 0x25d40 的表述为“解密函数收尾处”（原文未说明其为返回地址，图04显示跳转函数 0x25d50 为 ldp、0x25d54 为 ret）。脚本未本机复跑。
url: /docs/mobile/android/mobile-android-native-xor-string-unicorn-emulation-bn-patch/
draft: false
kb_aliases:
- native 字符串解密
- Unicorn 模拟解密字符串
- BinaryNinja 批量解密
- libmtguard 字符串加密
- ARM64 异或字符串
---

## 一句话结论

商业 App 的 native 加固常把字符串编译成密文并在运行时由统一函数异或解密（如 `dec(out, enc, key, len)` 四参数）；用 Binary Ninja 的 `get_code_refs` 找出该解密函数的全部调用点，把各段映射进 Unicorn 后从每个调用点前一条指令开始模拟执行到解密函数返回，读取 `out` 缓冲区内容回写 BN 数据库，即可批量把密文数据恢复成可读字符串（示例样本 libmtguard.so 中 `sub_25d14`）。

## 原理

- **混淆形态**：字符串常量被加密后存放在 `data_xxx`，每个使用点都调用 `sub_25d14(&out, &enc, key, len)`（示例参数为输出缓冲区指针、密文指针、密钥指针、长度），函数体只是密文与密钥逐字节异或。静态看调用点全是数据指针，无法 grep 明文。
- **为什么用模拟执行**：解密函数是纯函数且大量重复调用，逐个人工解密不现实；与其重写异或逻辑（还要处理密钥来源、长度、包装函数），不如让 Unicorn 直接跑目标代码本身，拿到真实输出，天然适配各种变体和后续加密升级。
- **BN 枚举调用点**：`bv.get_code_refs(dec_addr)` 返回所有引用解密函数地址的代码位置（bl 调用点）。对每个调用点取所在基本块，从块首向后找最后一条 `bl`/`b` 指令，模拟起点设为该指令地址 + 4——不能从块首或跳转指令本身开始，否则会执行分支跑飞。
- **内存映射**：按 `bv.segments` 把各段读入 Unicorn（先整段 `mem_map` 为 NONE，再逐段写数据并按可读/可写/可执行设置保护），在镜像末尾之外再映射一大块 RW 内存作为栈，设置 FP/SP。
- **hook 停止条件**：在解密函数入口 hook，若 `x0 == 0`（输出缓冲区指针为空）则停止并标记本次失败；正常情况模拟到解密函数收尾处（示例 0x25d40）结束，读 `x0`（out 指针）与 `x9`（长度）后 `uc.mem_read` 取明文，`bv.write` 写回对应数据地址，BN 视图立刻显示字符串。
- **坑点**：调用点之前必须恰好是给 x0 赋值的指令且中间没有其他跳转；BN 按需分析，不会一次给出全部引用，需要反复运行脚本直到没有新地址被解密。

## 触发条件

- Android ARM64 native 库中存在统一的字符串解密函数（多个参数：输出、密文、密钥、长度），调用点密集；
- 解密逻辑不依赖 JNI 环境/系统调用/全局初始化状态（纯内存运算），可被 Unicorn 独立仿真；
- 分析环境有 Binary Ninja（Python API）与 Unicorn（arm64 绑定）；
- 样本已完成加载并建立了基本分析（segments/基本块可用）。

## 利用步骤

1. 在 BN 中定位解密函数（示例 `sub_25d14`），确认参数含义与返回值；看若干调用点确认第一个参数是输出缓冲区。
2. 编写 `map_to_memory(bv, uc)`：按段映射全部 segment 并设置权限，末尾额外映射 RW 区作栈，写入 FP/SP。
3. `bv.get_code_refs(dec_addr)` 枚举调用点；对每个调用点定位基本块，从块首扫描到调用指令，记录最后一条 `bl`/`b` 的地址，模拟起点取其 +4。
4. 注册 `UC_HOOK_CODE`：命中解密函数且 `x0 == 0` 时 `emu_stop` 并标记失败。
5. `uc.emu_start(start, dec_addr + 0x2c)`（示例终点 0x25d40，函数收尾处）跑完，读 `x0`/`x9`，`uc.mem_read` 后 `bv.write` 回写明文。
6. 重复运行脚本（BN 分析是惰性的），直到不再产生新的解密结果；配合交叉引用检查是否还有未覆盖的解密调用。
7. 对解密失败或参数非静态的调用（x0 运行时才赋值），改用 Frida/unidbg 动态 hook 解密函数取返回值。

## PoC

```python
from binaryninja import *
from unicorn import *
from unicorn.arm64_const import *

def page_down(a): return a >> 12 << 12
def page_up(a):   return (a >> 12 << 12) + 0x1000

def map_to_memory(bv, uc):
    segs = bv.segments
    start, end = page_down(segs[0].start), page_up(segs[-1].end)
    uc.mem_map(start, end - start, UC_PROT_NONE)
    for seg in segs:
        uc.mem_write(seg.start, bv.read(seg.start, seg.length))
        prot = UC_PROT_READ
        if seg.executable: prot |= UC_PROT_EXEC
        if seg.writable:   prot |= UC_PROT_WRITE
        uc.mem_protect(page_down(seg.start), page_up(seg.end) - page_down(seg.start), prot)
    stack = (end >> 12 << 12) + 0x1000
    uc.mem_map(stack, 0x10000000, UC_PROT_READ | UC_PROT_WRITE)
    uc.reg_write(UC_ARM64_REG_FP, stack)
    uc.reg_write(UC_ARM64_REG_SP, stack + 0x10000000 // 2)

DEC = 0x25d14
def hook(uc, addr, size, _):
    global emu
    if addr == DEC and uc.reg_read(UC_ARM64_REG_X0) == 0:
        uc.emu_stop(); emu = False

def decrypt_all(bv, uc):
    uc.hook_add(UC_HOOK_CODE, hook)
    for ref in bv.get_code_refs(DEC):
        emu = True
        bb = bv.get_basic_blocks_at(ref.address)[0]
        start = bb.start
        for ins in bb:                       # 找调用前最后一条 bl/b，模拟从其后开始
            if ins[0][0].text in ('bl', 'b'):
                start = ins.address + 4
        uc.emu_start(start, 0x25d40)         # 跑到解密函数收尾（0x25d40）
        if emu:
            out = uc.reg_read(UC_ARM64_REG_X0)
            ln  = uc.reg_read(UC_ARM64_REG_X9)
            bv.write(out, uc.mem_read(out, ln))   # 明文回写 BN 数据库
        uc.reg_write(UC_ARM64_REG_X0, 0)
```

## 变体与关联

- Java 层同类“字节数组异或”批量还原见 [[mobile-android-apk-xor-string-batch-deobfuscation]]；本卡是其边界中“解密在 native .so”时的补充方案。
- 若解密函数被内联/控制流平坦化，先做间接跳转与平坦化还原（同批 [[mobile-android-native-return-indirect-jump-unicorn-patch]]），再跑本脚本。
- 密钥来自运行时（JNI 参数、资源、网络）时，模拟拿不到正确 key，需动态 hook 解密函数。
- 其他模拟执行驱动 native 分析的例子：[[mobile-android-jni-native-unicorn-emulation-constant-extraction]]、[[mobile-android-sig3-unidbg-trace-crc32-whitebox-aes-hmac]]。

## 检测与防御

- 这是分析侧技术；对应防护：字符串加密升级为运行时派生密钥/白盒（解密钥依赖设备状态）、解密函数内联与混淆、反调试/反模拟（检测 tracer、校验内存完整性）。
- 对攻击/分析者的检测点：静态工具中出现对 .so 的大规模 Unicorn 映射与 `bv.write` 回写等异常分析行为（企业环境可监控分析主机进程）。
