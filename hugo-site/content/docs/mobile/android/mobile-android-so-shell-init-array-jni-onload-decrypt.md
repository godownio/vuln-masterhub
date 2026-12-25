---
id: mobile-android-so-shell-init-array-jni-onload-decrypt
title: Android SO 壳 JNI_OnLoad 自解密分析：init_array 内按页回扫 ELF magic 定位模块基址 + 解析程序头 mprotect 后流密码逐字节解密 + cacheflush
type: scenario
domain: mobile
path: mobile/android
technique: android-so-shell-init-array-elf-magic-mprotect-jni-onload-decrypt
tags:
- android
- native
- so
- elf
- init-array
- jni-onload
- mprotect
- unpacking
- reverse
- arm32
- pseudo-code
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1299
  verified_at: '2026-12-15T08:43:17+08:00'
  notes: 已对照原文全文与唯一图片（init_array 循环示意）核对：按页回扫 0x464C457F 求基址、程序头 p_type==1/p_flags 5/6 求段区间、mprotect(…,3)→逐字节流密码解密 0x1000~0x2AB4→mprotect(…,5)→缓存刷新、/proc/self/maps sscanf 解析均与原文汇编/伪代码一致；纯静态分析无 PoC 已在卡内注明；原文未给样本版本，affected_versions 留空正确；未实测
url: /docs/mobile/android/mobile-android-so-shell-init-array-jni-onload-decrypt/
draft: false
kb_aliases:
- so 壳 init_array 分析
- init_array 解密 JNI_OnLoad
- 内存回扫 ELF magic 定位基址
- ELF 程序头求 PT_LOAD 段
- so 自解密代码还原
- libshella init_array
---

## 一句话结论

面对把 JNI_OnLoad 代码页加密的 Android SO 壳（本文样本 libshella_3.0.0.0.so），从 `.init_array` 指向的构造函数切入：它先以“地址 & 0xFFFFF000 按页回退 0x1000，直到读到 0x464C457F（ELF magic）”反推自身 so 在内存中的基址，再遍历 ELF program header 找到 PT_LOAD 的 RX/RW 段范围，`mprotect` 改成 RW 后对 `0x1000~0x2AB4` 做逐字节自定义流密码解密，再 `mprotect` 回 RX 并刷新指令缓存（cacheflush），JNI_OnLoad 明文即可还原；壳还把基址存进全局变量备用。

## 原理

- **为什么从 init_array 入手**：`.init_array` 是 ELF 的构造函数指针数组，linker 在 `dlopen` 映射 so 后、`JNI_OnLoad` 之前就调用它。SO 壳把 JNI_OnLoad 所在代码页加密，并把自己的解密逻辑放在 init_array 函数里就地执行——因此密文代码页与解密代码在同一 so 里，静态分析从 init_array 目标函数进入就能看到完整算法。
- **第 1 步：内存回扫 ELF magic 求基址**（原文 sub_763FA944）：
  - 取 init_array 函数自身的地址，`BIC R3, R3, #0xFF0; BIC R3, R3, #0xF` 做 0x1000 页对齐；
  - 循环读 `*(DWORD*)addr` 与 `0x464C457F`（`\x7fELF` 小端）比较，不等则 `addr -= 0x1000`；
  - 伪代码：`for (var_8 = init_array_addr & 0xFFFFF000; *(uint32_t *)var_8 != 0x464C457F; var_8 -= 0x1000);`
  - 成立原因：ELF 头（magic）位于 so 映射区起始页，从代码页按页向下回退必定命中；比依赖 `/proc/self/maps` 或 linker 结构体更简单粗暴。
- **第 2 步：解析 ELF 程序头求段区间**：
  - `e_phoff = *(DWORD*)(base + 0x1C)`，程序头表 = base + e_phoff；`e_phnum = LDRH [base+0x2C]`（2 字节）；
  - 每项 0x20 字节：`p_type @+0`、`p_vaddr @+8`、`p_memsz @+0x10`、`p_flags @+0x18`；
  - `p_type==1`（PT_LOAD）且 `p_flags==5`（R+X）→ 记段尾 `(vaddr+memsz+0xFFF)&0xFFFFF000` 到 var_1C；`p_type==1` 且 `p_flags==6`（RW）→ 记 `vaddr&0xFFFFF000` 到 var_20、段尾到 var_24 并 break。这套“遍历程序头找可执行段与可写段”的写法是壳计算 mprotect 区间的通用手法。
- **第 3 步：mprotect → 流密码解密 → mprotect 回 RX → cacheflush**：
  - 解密范围来自全局 `dword_76002008`：`var_38 = dword >> 16 = 0x1000`，`var_3C = (dword << 16) >> 16 = 0x2AB4`，`var_40 = 0x1AB4`；`mprotect(base + 0x1000, ((0x1AB4/0x1000)+1)*0x1000 = 0x2000, 3)` 改 RW；
  - 初始状态：`var_11=0x2B, var_12=0x99, var_13=0x20, var_14=0x15`（另有 `~(0x2B ^ 0x45) = 0x91` 派生字节）；对 `var_18 = 0x1000 .. 0x2AB4` 逐字节：`var_31 = mem[base+var_18]`；`var_2A = ((var_12-var_13) ^ (var_18+var_14)) ^ var_11`（取低 8 位）；`mem[base+var_18] ^= var_2A`；`mem[base+var_18] += (var_13 & var_14) ^ var_12`；随后用 `var_31`（原字节）与 `var_18` 更新 `var_11..var_14` 四个状态字节（自修改式流密码）；
  - 解密后 `mprotect(base + 0x1000, 0x2000, 5)` 恢复 RX，调用 `sub_B39E47E8(addr, len)` 做缓存刷新（对应 Android 的 cacheflush/__clear_cache），最后 `dword_AF7A5008 = base` 保存基址。
- **配套 helper：/proc/self/maps 地址归属判断**（原文另一函数 sub_A54EF5B4）：`fopen("/proc/self/maps","r")` → `fgets(line, 0x400)` → `sscanf(line, "%lx-%lx %s %s %s %s %s", &start, &end, ...)` → 若目标地址不落在 `[start, end)` 内继续读下一行，命中即返回（0），EOF 返回 -1；壳以 `base+0x1000`（dword_A54F1008）为目标地址，用于确认某地址是否位于自身映射区间内。
- **为什么可静态还原**：解密算法完全内联在 init_array 函数里（无外部调用），把汇编逐句翻成伪代码即可写成脚本复现；也可在 mprotect 回 RX 时点动态 dump。

## 触发条件

- 目标 so 的 `JNI_OnLoad` 在 IDA 中无法反编译（代码页为密文/乱码），且 `.init_array`（或 DT_INIT_ARRAY）有非空函数指针。
- 样本为 32 位 ARM（ARM/Thumb）so，IDA 已识别 init_array 符号；分析者能对照 ARM 汇编读控制流与调用约定。
- 样本类似 libshella_3.0.0.0.so（把解密逻辑放在 init_array 中自解密）。原文未给出该样本的包名/来源等版本信息。

## 利用步骤

1. IDA 打开 so，定位 `.init_array`/`init_array` 符号，进入其指向的构造函数（本文 sub_763FA944）。
2. 先看控制流：出现“页对齐（BIC #0xFFF）+ 按 0x1000 递减 + 比较 0x464C457F”即判为内存 ELF magic 回扫基址，记下 var_8 = 模块基址。
3. 找 `base+0x1C`（e_phoff）/`base+0x2C`（e_phnum，LDRH）与按 `p_type==1 && p_flags==5/6` 求区间、`+0x20` 步进的循环 → 得到 mprotect 范围来源。
4. 在 `mprotect(..., 3)` 前后找初始化的状态字节与解密 for 循环，把汇编逐句翻成伪代码，写出解密函数。
5. 写脚本复现：对 so 文件按虚拟地址/内存偏移建立模型，取 `0x1000~0x2AB4` 区段用上述流密码解密，把明文 patch 回原 so 或用 IDA Python 改写字节，再看 JNI_OnLoad。
6. 验证：明文 JNI_OnLoad 出现（可继续分析 RegisterNatives/静态注册函数）。原文止步于伪代码还原，未给出可执行脚本。

## PoC

原文无 PoC（纯静态分析，未提供可执行脚本）。以下为原文伪代码与关键汇编摘录：

```c
/* ① 按页回扫 ELF magic 定位 so 基址（原文伪代码） */
unsigned int var_8;
for (var_8 = init_array_addr & 0xFFFFF000; *(uint32_t *)var_8 != 0x464C457F; var_8 -= 0x1000)
    ;
```

```asm
; 关键序列（原文）
LDR R3, =(init_array - 0x763FA964)
ADD R3, PC, R3              ; init_array
BIC R3, R3, #0xFF0
BIC R3, R3, #0xF            ; 页对齐
STR R3, [R11,#var_8]
...
loc_763FA97C
LDR R3, [R11,#var_8]
LDR R2, [R3]
LDR R3, =0x464C457F         ; ELF magic
CMP R2, R3
BNE loc_763FA970            ; 不匹配 → SUB R3,#0x1000 继续
```

```c
/* ② 遍历程序头求 RX/RW 段（原文伪代码节选） */
var_C = *(_DWORD *)(var_8 + 0x1C) + var_8;          /* e_phoff → 程序头表 */
while (*(_WORD *)(var_28 + 0x2C) > var_10) {        /* e_phnum */
    if (*(_DWORD *)var_C == 1 && *(_DWORD *)(var_C + 0x18) == 5)   /* PT_LOAD + RX */
        var_1C = (*(_DWORD *)(var_C + 0x8) + *(_DWORD *)(var_C + 0x10) + 0xFFF) & 0xFFFFF000;
    else if (*(_DWORD *)var_C == 1 && *(_DWORD *)(var_C + 0x18) == 6) { /* PT_LOAD + RW */
        var_20 = *(_DWORD *)(var_C + 0x8) & 0xFFFFF000;
        var_24 = (*(_DWORD *)(var_C + 0x8) + *(_DWORD *)(var_C + 0x10) + 0xFFF) & 0xFFFFF000;
        break;
    }
    var_10++; var_C += 0x20;
}
```

```c
/* ③ mprotect 后流密码逐字节解密（原文伪代码；原文此处 ar12 为 var_12 之笔误） */
mprotect(base + 0x1000, 0x2000, 3);                 /* RW */
for (var_18 = 0x1000; var_18 <= 0x2AB4; var_18++) {
    var_31 = *(uint8_t *)(base + var_18);
    var_2A = (uint8_t)(((var_12 - var_13) ^ var_18 + var_14) ^ var_11);
    *(uint8_t *)(base + var_18) ^= var_2A;
    *(uint8_t *)(base + var_18) += (uint8_t)((var_13 & var_14) ^ var_12);
    var_11 += (uint8_t)(var_12 + var_13 - var_14) & var_31 & var_18;
    var_12 += (uint8_t)(var_18 + var_11) ^ var_31;
    var_13 ^= (uint8_t)(var_31 - var_11) ^ var_18;
    var_14 += (uint8_t)(var_18) - (var_31 + var_11);
}
mprotect(base + 0x1000, 0x2000, 5);                 /* RX */
sub_B39E47E8(base + 0x1000, 0x1AB4);                /* 缓存刷新 */
*(uint32_t *)dword_AF7A5008 = base;                 /* 保存基址 */
```

```c
/* 配套：/proc/self/maps 行解析（原文伪代码） */
var_8 = fopen("/proc/self/maps", "r");
while (feof(var_8) == 0) {
    fgets(&line, 0x400, var_8);
    sscanf(line, "%lx-%lx %s %s %s %s %s", &var_810, &var_814, ...);
    if (var_810 > target || var_814 <= target) continue;
    /* 命中：target 位于该映射区间 */
}
```

## 变体与关联

- 同一样本另一段流程：[[mobile-android-so-shell-tail-config-inflate-block-decrypt]]（读尾部附加配置、raw deflate 解压并解密真实段表）。
- 同类脱壳/提取：[[mobile-android-shell-so-embedded-elf-carve-extract-dat]]（静态 carve 内嵌 ELF）、[[mobile-android-encrypted-so-runtime-dlopen-extraction]]（让 App 运行时解密落盘再提取）。
- 动态替代思路（原文未做）：Frida hook `mprotect`，在 `mprotect(base+0x1000, 0x2000, 5)` 前后 dump 解密后的内存；或在解密循环结束处下断点 dump。
- 变体：`/proc/self/maps` 的 `sscanf("%lx-%lx ...")` 解析也常用于 Android 进程内定位 so 基址、反调试/完整性校验范围判定，写法可复用到任意 so 定位场景。
- 边界：本卡中的偏移（0x1000/0x2AB4）、初始状态字节（0x2B/0x99/0x20/0x15）都是该样本取值；不同壳/版本需按同一模式重新识别，不能硬编码。

## 检测与防御

- 检测（逆向/取证视角）：so 的 `.init_array` 函数里出现“页对齐 + 逐页回退 + 比较 0x464C457F”的循环、mprotect RW→RX 切换、逐字节自修改式解密循环；二进制中引用 `/proc/self/maps` 并 sscanf `%lx-%lx`。
- 分析/防御：对加壳 so 可从 init_array 切入静态还原解密算法（或运行时在 mprotect RX 时 dump）；对安全产品可用 YARA 匹配这些特征识别加壳 so；应用侧此类自解密常见于商业壳与恶意 SDK，需注意其隐藏的真实 JNI 逻辑。
