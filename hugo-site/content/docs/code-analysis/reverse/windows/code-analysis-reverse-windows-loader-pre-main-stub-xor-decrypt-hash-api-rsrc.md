---
id: code-analysis-reverse-windows-loader-pre-main-stub-xor-decrypt-hash-api-rsrc
title: 加载器在 tmainCRTStartup 中、wWinMain 前用硬编码 key XOR 解密 .text 存根：100MB 索引表混淆计算地址，存根哈希解析 API 并按 .rsrc 偏移解密内存加载下一阶段
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: loader-pre-main-stub-xor-decrypt-hash-api-rsrc
tags:
- windows
- pe
- loader
- xor
- self-decrypting-code
- pre-main
- crt-startup
- api-hash
- pe-resource
- in-memory-loading
- ssload
- malware-analysis
- reverse-engineering
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1105
  verified_at: '2026-12-13T02:09:03+08:00'
  notes: 已对照原文全文与16图核对：tmainCRTStartup 中 wWinMain 前调用 sub_4511AF、strcpy 硬编码 key、LocalAlloc 0x5F5E100 索引表 vi[i]=i 与 XOR key%0x1A、loc_433B1E 偏移、sub_451392 push 0x50DCF0 取 rsrc 密文、GetProcAddressByHash 解析 VirtualAlloc/LoadLibraryA/GetProcAddress 均与截图一致；宏链与 SSLoad 反分析按同族 verified 卡跳过成立；无 CTF 名；未复跑样本
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-loader-pre-main-stub-xor-decrypt-hash-api-rsrc/
draft: false
kb_aliases:
- wWinMain 前解密代码存根
- tmainCRTStartup 内解密调用
- pre-main stub decryption
- 入口前自解密
- 100MB 索引表混淆
- GetProcAddressByHash 哈希解析 API
- 不调用 FindResourceA/LockResource
- .rsrc 偏移直取密文
- PatchUp.exe 伪装加载器
- SSLoad PhantomLoader
---

## 一句话结论

样本伪装成杀毒厂商的合法模块（PatchUp.exe），把下一阶段（SSLoad）以 XOR 密文放在 `.rsrc`，并在 `tmainCRTStartup` 中、`wWinMain` 之前调用解密函数：先 `LocalAlloc` 100MB 并填入 `vi[i]=i` 的索引表，用表内取值加固定算术混淆出目标地址（`loc_433B1E + 0x15D38`），再用 `.text` 中的硬编码 26 字节 key 循环 XOR 解密 2000 字节 `.text` 存根；解密后的存根通过 `GetProcAddressByHash` 从 kernel32 哈希解析出 `VirtualAlloc/LoadLibraryA/GetProcAddress`，并按传入的 `.rsrc` 内密文偏移（而非 `FindResourceA`/`LockResource`）解密下一阶段在内存中加载，从而同时规避 wWinMain 断点、静态字符串特征和常见资源断点。

## 原理

- **执行时机前移**：`tmainCRTStartup` 是 MSVC CRT 的启动入口，在完成堆/异常/全局构造初始化后、调用 `wWinMain` 之前执行。把解密逻辑挂在这里（示例中在 `ms_exc.registration.TryLevel` 设置后、`if (StartupInfo.dwFlags & 1)`/`wWinMain` 之前调用 `sub_4511AF()`），分析者在 `wWinMain`/`main` 下的断点根本不会先命中；静态查看入口函数也看不到恶意逻辑。
- **代码存根密文 + 硬编码 key**：需要执行的存根（起始 `loc_449856`）在磁盘上是一段随机字节，IDA 反汇编显示为无效指令/`int 3` 填充；key 以字符串形式藏在 `.text`（示例 `"YKfPlrvLp0<Bas&J>%duZNt@l"` 加结尾 `\x00`，共 26 字节，循环取 `key[j % 0x1A]`），目标地址由 `loc_433B1E + 0x15D38` 这类基址加固定偏移算出。
- **100MB 索引表混淆**：解密前 `LocalAlloc(0, 0x5F5E100)`（约 100MB）并写满 `vi[i]=i`，再用 `90*vi[12]+89400`、`-665*j*vi[0]` 一类表内值与算术组合来推导偏移/索引。对分析者是大量噪声和可疑的大分配行为；对自动化静态分析则打断常量传播（本例 `vi[0]=0` 使乘法项归零，实际索引退化为线性，可据此写脚本还原）。
- **哈希解析 API**：解密出的存根不依赖导入表，而是先取 kernel32 基址，再调用 `GetProcAddressByHash(base, 常量)` 解析 `VirtualAlloc`、`LoadLibraryA`、`GetProcAddress` 等函数地址；导入表里看不到这些 API，字符串扫描也找不到函数名。
- **绕开资源 API 断点**：常规分析习惯在 `FindResourceA`/`LockResource` 下断点。本样本不调用它们，而是把 `.rsrc` 中加密 SSLoad 的偏移（示例经 `push 0x50DCF0` 参数传给解密存根）直接交给存根，由其用同一 XOR key 解密后交给 `VirtualAlloc` 并内存加载——磁盘上无明文 PE，进程内也不出现模块加载记录。
- **伪装与抗静态扫描**：PE 元数据/文件名伪装成 360 Total Security 的 `PatchUp.exe` 模块，降低用户与自动签名的怀疑；真正逻辑全部在运行时解密，使磁盘特征与内存行为脱节。

## 触发条件

- 32 位 PE（本例 PE32，ImageBase 0x400000），加载器逻辑由 CRT 启动代码在 `wWinMain` 前调用；
- `.text` 中保留硬编码 XOR key 与密文存根，`.rsrc`（或其它节区）放置同 key 加密的下一阶段 PE；
- 运行环境允许 100MB 级 `LocalAlloc` 与 `VirtualAlloc`（常规桌面环境均可）；
- 分析者需要还原时，需能定位 CRT 启动调用并识别 key/目标偏移，或动态在解密完成后 dump。

## 利用步骤

1. 构造伪装成合法厂商模块的 EXE；把真正逻辑编译为独立存根，XOR 加密后写入 `.text` 的预留区域，key 以字符串常量形式放在附近并补齐结尾 `\x00`。
2. 在 `tmainCRTStartup`（或 TLS 回调等 `wWinMain` 前钩子）里调用解密函数：分配 100MB 索引表、用算术混淆计算密文起始地址，按 key 循环 XOR 解密存根，然后跳入。
3. 存根内取 kernel32 基址，用哈希表解析 `VirtualAlloc/LoadLibraryA/GetProcAddress`；按资源目录自行定位 `.rsrc` 密文偏移，用同一 key 解密下一阶段 PE，`VirtualAlloc` 后手动映射/解析导出并调用。
4. 分析/复现：在 `tmainCRTStartup` 中对可疑 `LocalAlloc(0x5F5E100)`、`strcpy` key、异或循环下断；用 IDAPython 把密文按 key 解密并 patch 回 IDB，恢复存根反汇编；再跟进存根内的哈希解析与 `.rsrc` 偏移解密，dump 下一阶段。

## PoC

```python
# IDAPython：按 key 解密 .text 存根并 patch 回 IDB（示例参数按样本调整）
# key = "YKfPlrvLp0<Bas&J>%duZNt@l" + "\x00"（26 字节），start_ea = 0x449856，size = 2000
def decrypt(key, data):
    out = bytearray(data)
    for i in range(len(out)):
        # 样本的 100MB 索引表使 *buffer[0] = 0，索引线性化
        out[i] ^= key[i % len(key)]
    return bytes(out)

data = idaapi.get_bytes(0x449856, 2000)
idaapi.patch_bytes(0x449856, decrypt(b"YKfPlrvLp0<Bas&J>%duZNt@l\x00", data))
```

```text
# 定位思路
tmainCRTStartup 中 wWinMain 调用前 → 可疑 call（本样本 sub_4511AF）
→ LocalAlloc(0, 0x5F5E100) + 填 vi[i]=i 的表 + strcpy 的 key 字符串
→ 目标 = 基址 loc_433B1E + 0x15D38；XOR 长度 2000，key 取模 0x1A
```

解密后的存根中可见：取 kernel32 基址 → `GetProcAddressByHash(...,"VirtualAlloc"/"LoadLibraryA"/"GetProcAddress" 对应哈希常量)` → 以 `push 0x50DCF0` 一类参数传入 `.rsrc` 密文偏移并由解密存根处理。

## 变体与关联

- **入口时机变体**：TLS 回调（加载器映射后、OEP 前）同样能在 `wWinMain` 前执行，见 [[code-analysis-reverse-windows-pe-add-tls-callback-manual-patch]]；也可挂在全局对象构造、静态初始化或入口点第一段存根。
- **同族变体**：另一路 SSLoad 变种把 loader 做成 DLL 的 `DllRegisterServer` 导出，用 28 字节 key 自解密代码段并解密 `.data` 中的嵌入 PE，见 [[pentest-c2-dllregister-xor-selfdecrypt-embedded-pe-loader]]；本例是 EXE + CRT 启动阶段 + `.rsrc` 的变体。
- **哈希解析 API**：常见哈希算法有 ROR13、FNV1a、CRC32 等，见 [[code-analysis-reverse-obfuscation-shellcode-api-hash-ror13-blobrunner]]、[[code-analysis-reverse-obfuscation-salted-fnv1a-api-hash-resolve]]、[[code-analysis-reverse-obfuscation-wildcard-dll-crc32-resolution]]。
- **资源定位变体**：不调用 `FindResourceA/LockResource`、直接解析 PE 资源目录或用硬编码偏移取密文的做法，还可与资源节三层次目录解析、资源节嵌入 PE 还原等分析卡配合使用。
- **后续链**：解密出的 SSLoad 会做 PEB 反调试、按 GUID+PID 建互斥体、检查 `%APPDATA%\Microsoft` 下随机目录，并通过 `/api/gateway` 上报指纹进入 C2 信标（同族协议见 [[pentest-c2-ssload-loader-gateway-tasks-protocol]]）。

## 检测与防御

- **运行前**：对伪装合法厂商名/签名的游离 EXE 做签名与来源校验；检测 `.text` 中高熵区域与紧邻的可疑字符串 key；邮件/终端阻断宏与脚本投放链（上游文档宏链见 [[pentest-initial-access-word-macro-userform-caption-jscript-encode]]）。
- **运行中**：监控进程早期（主函数前）对自身 `.text` 的写入/解密、100MB 级 `LocalAlloc`/`HeapAlloc`、`GetProcAddressByHash` 式的无导入 API 解析、读取 `.rsrc` 后直接 `VirtualAlloc` 写入 PE 头的组合；这些行为在正常软件中罕见。
- **内存取证**：对可疑进程 dump 后按 MZ/PE 头扫描内存；在 CRT 启动后、`wWinMain` 前下断或对 `LocalAlloc(0x5F5E100)` 设条件断点，解密后 dump 存根与资源明文。
- **缓解**：WDAC/AppLocker 限制未签名 EXE；开启 CFG/CIG 提高手动映射后跳转难度；EDR 对自修改代码与可疑大分配做关联告警。
