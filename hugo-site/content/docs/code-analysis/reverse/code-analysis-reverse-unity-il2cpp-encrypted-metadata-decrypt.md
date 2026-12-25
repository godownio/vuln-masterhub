---
id: code-analysis-reverse-unity-il2cpp-encrypted-metadata-decrypt
title: Unity IL2CPP 加密 global-metadata.dat 还原：对照 il2cpp 源码定位 LoadMetadataFile 解密函数，复刻 key[(i+i/0x84)%0x84] 异或并修复文件头后交给 Il2CppDumper
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: unity-il2cpp-encrypted-metadata-decrypt
tags:
- reverse
- unity
- il2cpp
- android
- global-metadata
- metadata-decryption
- il2cppdumper
- ida
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1036
  verified_at: '2026-12-10T08:59:53+08:00'
  notes: 已对照原文并抽核图05-09核对：调用链 sub_47C770→sub_4B5564→sub_513060→sub_512FDC、CLKFIL\rMETIDITI\nDIT 文件名还原、图09 解密公式 dword_5DCF6C[(v5+v5/0x84)%0x84] 4 字节异或与卡一致；卡内指出的原文 C 代码 fwrite 目标句柄笔误属实；与 dumper/frida-setupmethods 卡为互补路线（cos 0.92-0.95 但路线相反），独立成卡成立；未验证：未实际解密样本
url: /docs/code-analysis/reverse/code-analysis-reverse-unity-il2cpp-encrypted-metadata-decrypt/
draft: false
kb_aliases:
- baby unity3d
- global-metadata.dat 解密
- 加密文件名 CLKFIL 还原
- MetadataLoader LoadMetadataFile 定位
- Il2CPP metadata XOR key
- il2cpp_init 调用链对照源码
---

## 一句话结论

当 Unity IL2CPP 应用把 `global-metadata.dat` 加密、导致 Il2CppDumper 解析失败时，可以对照开源 il2cpp 源码，沿 `il2cpp_init → Runtime::Init → MetadataCache::Initialize → MetadataLoader::LoadMetadataFile` 的调用链在 IDA 中逐层定位加载与解密逻辑（样本还把文件名混淆成 `CLKFIL\rMETIDITI\nDIT`、在加载时还原为 `global-metadata.dat`），复刻解密函数对文件做 `key[(i + i/0x84) % 0x84]` 的 4 字节异或（key 为 132 个 dword 常量），再把文件头改回标准 metadata 结构，即可让 Il2CppDumper 正常输出 `dump.cs`/`script.json` 继续逆向。

## 原理

- **IL2CPP metadata 是反射根基**：Unity IL2CPP 把 C# 编译成原生代码（Android 为 `libil2cpp.so`），但类名/方法名/字符串常量等元数据仍保存在 `global-metadata.dat`，运行时由 `MetadataCache::Initialize()` → `MetadataLoader::LoadMetadataFile()` 读入并按标准文件头（sanity/version/各段 offset、count）索引。Il2CppDumper 正是静态解析这个文件并把方法地址映射回名称。
- **保护方式**：样本把 metadata 整体加密，并把文件名混淆成 `CLKFIL\rMETIDITI\nDIT`；`LoadMetadataFile` 的调用方先把它还原成 `global-metadata.dat`，再进入解密逻辑。直接拿 APK 里的 `.dat` 喂 Il2CppDumper 会因 magic/结构不符而失败。
- **为什么要对照源码**：IL2CPP 导出的 `il2cpp_init` 没有符号，编译优化后同一调用链上函数众多、伪代码参数还可能丢失；用同版本 il2cpp 源码（如公开镜像）对照每层函数的上下文（初始化顺序、对 metadata 头字段的访问、内存映射调用），可以从“一堆 sub_xxx”里认出 `Runtime::Init`（样本 `sub_47C770`）、`MetadataCache::Initialize`（`sub_4B5564`）与 `LoadMetadataFile`（`sub_513060`）。
- **找解密点的方法**：在 `LoadMetadataFile` 内外逐行比较 IDA 伪代码与源码，凡源码里没有、且对文件缓冲区做循环变换的代码就是保护层——样本中为 `sub_512FDC`：对缓冲区按 4 字节整数与常量表异或，索引为 `(i + i/0x84) % 0x84`（`0x84 = 132` 即 key 数组元素个数；`i` 为字节偏移、步长 4）。原文的伪代码是作者“对着源码不断修改 + 一点猜测”手动还原的，关键常量与公式需与二进制再核对。
- **为什么要修复文件头**：Il2CppDumper 依赖标准 `Il2CppGlobalMetadataHeader`（sanity 常量、版本、各段偏移/数量）。解密只还原了内容，若文件头字段被保护层改过，需要改回标准值（通用 metadata 的 sanity 为 `0xFAB11BAF`）后工具才能解析。
- **后续链路**：解密后的 metadata + `libil2cpp.so` 交给 Il2CppDumper 生成 `dump.cs`/`script.json`/DummyDll，再用其 `ida_py3.py` 恢复符号；随后可按 `dump.cs` 里的 RVA（样本 `CheckFlag=0x518A24`）在 IDA 中定位校验函数，从 `TypeInfo` 固定偏移读 password/iv、从 `StringLiteral` 读密文，AES 解密得到 flag（动态替代路线见关联卡）。

## 触发条件

- 目标为 Unity IL2CPP 打包（APK 内 `lib/<abi>/libil2cpp.so` + `global-metadata.dat`），且 metadata 被加密/头被改，Il2CppDumper 报错或输出错乱。
- 有 IDA 与对应版本的 il2cpp 源码可对照；能在离线环境修改文件。
- `libil2cpp.so` 未把 `LoadMetadataFile` 调用链重度虚拟化/混淆（若如此需先脱壳或转运行时路线）。
- 解密算法可由静态分析还原（对称 XOR 表类最简单；若为复杂算法可考虑运行时 dump 解密后的内存）。

## 利用步骤

1. 解包 APK，取出 `libil2cpp.so` 与 `global-metadata.dat`；先跑一次 Il2CppDumper 确认失败形态（magic/版本错误）。
2. IDA 打开 `libil2cpp.so`，从导出 `il2cpp_init` 一路跟进，对照同版本 il2cpp 源码识别 `Runtime::Init`、`MetadataCache::Initialize`、`MetadataLoader::LoadMetadataFile`（伪代码参数缺失时结合汇编确认实参）。
3. 在加载路径中找“源码里不存在”的缓冲区变换循环，定位解密函数（样本 `sub_512FDC`）；还原 key 表与索引公式：按 4 字节异或，`key[(i + i/0x84) % 0x84]`，key 共 132 个 dword。
4. 用 Python/C 复刻解密（原文给了 C 版本；注意其 `fwrite` 目标句柄写成了已关闭的输入文件，需改为输出文件），得到解密后的 metadata。
5. 把文件头改回标准 `Il2CppGlobalMetadataHeader`（sanity/version/各段偏移等），否则工具仍会拒绝解析。
6. `Il2CppDumper <libil2cpp.so> <decrypted-global-metadata.dat> <outdir>` 生成 `dump.cs`、`script.json`、DummyDll；IDA 中运行 `ida_py3.py` 选 `script.json` 恢复符号。
7. 按 `dump.cs` 偏移定位关键方法（样本 `CheckFlag=0x518A24`），结合 `TypeInfo`/`StringLiteral` 读取参数与密文；无法静态恢复时转 frida-il2cpp-bridge 动态取参。

## PoC

```python
# 复刻样本解密：4 字节异或，key[(i + i//0x84) % 0x84]（key 为 132 个 dword，完整表按样本提取）
data = bytearray(open('global-metadata.dat', 'rb').read())
key = [0xF83DA249, 0x15D12772, 0x40C50697, 0x984E2B6B, 0x14EC5FF8, 0xB2E24927, 0x3B8F77AE, 0x472474CD,
       # ... 其余 124 个 dword ...
       ]
assert len(key) == 132
for k in range(len(data) // 4):
    i = k * 4
    v = int.from_bytes(data[i:i+4], 'little') ^ key[(i + i // 0x84) % 0x84]
    data[i:i+4] = v.to_bytes(4, 'little')
open('metadata.dec', 'wb').write(data)  # 之后按标准头修复 sanity/version 再喂 Il2CppDumper
```

```text
样本观察：
- 混淆文件名 "CLKFIL\rMETIDITI\nDIT" 在 LoadMetadataFile 前被还原为 "global-metadata.dat"；
- 调用链：il2cpp_init → Runtime::Init(sub_47C770) → MetadataCache::Initialize(sub_4B5564)
  → LoadMetadataFile(sub_513060) → 解密函数 sub_512FDC；
- 解密后需“把文件头改回去”才能被 Il2CppDumper 接受。
```

## 变体与关联

- 关联：[[code-analysis-reverse-unity-il2cpp-dumper-symbol-recovery]] 覆盖“metadata 未加密/已解密后”的 Il2CppDumper + IDA/Ghidra 符号恢复流程；本卡补上“加密 metadata 如何定位并还原”的前置环节。
- 关联：[[code-analysis-reverse-unity-il2cpp-frida-setupmethods-symbol-recovery]] 是另一种思路——不解密 metadata，而是让游戏运行时解密后用 Frida hook `SetupMethodsLocked` 还原符号；本卡是静态修复文件路线。
- 关联：[[code-analysis-reverse-unity-il2cpp-frida-bridge-hook-args]]（同一实战的 frida-il2cpp-bridge 动态取参路线）。
- 变体：保护层可改为修改文件头字段/二次解密/文件名与路径混淆/分块加密；解密可以是 XOR 表、滚动密钥、AES 等，方法不变：源码对照找差异、必要时运行时 dump 解密后内存。
- 边界：作者手动还原的伪代码存在“猜测”成分，公式/常量需以二进制为准；若加载链被虚拟化或重度混淆，静态还原成本高，优先走运行时。

## 检测与防御

- 分析方：先备份原始文件与哈希；密钥表与索引公式从二进制提取后用小段样本验证（解密后 magic/version 合理即对）。
- 出题/保护视角：加密 metadata + 混淆文件名 + 篡改头字段能挡住直接使用 Il2CppDumper，但解密逻辑必须随客户端下发，静态对照 + 运行时 dump 仍可还原；关键算法/密钥应放服务端。
- 检测信号（防护方）：`LoadMetadataFile` 路径中出现非标准循环变换、异或常量表或对文件头的重写；`global-metadata.dat` 的熵与 magic 异常。
