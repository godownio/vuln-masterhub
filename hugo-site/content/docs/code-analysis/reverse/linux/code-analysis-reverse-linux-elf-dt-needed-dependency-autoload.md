---
id: code-analysis-reverse-linux-elf-dt-needed-dependency-autoload
title: ELF DT_NEEDED 依赖注入：改 libUE4.so 动态段把外挂 so 设为依赖，linker 加载主库时自动加载并执行其 init_array
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: elf-dynamic-dt-needed-injection
tags:
- linux
- elf
- reverse-engineering
- dt-needed
- dynamic-section
- code-injection
- android
- shared-library
- linker
- game-hacking
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1019
  verified_at: '2026-12-10T02:43:39+08:00'
  notes: '已对照原文与图01/02/03/04核对：崩溃日志 UnsatisfiedLinkError: library "libGame.so" not found: needed by .../libUE4.so、readelf -d 36 entries（NEEDED 含 libGame.so/libplaycore.so 等）、图03 十六进制视图 DT_STRTAB d_ptr 0xE0D7A4(=14735268)+DT_STRSZ 39203051=53938319（计算器一致）、sub_27F0 中 pthread_create(...,main_hack,...) 均与卡片一致；PT_DYNAMIC/DT_NEEDED 递归加载与 init_array 执行原理准确。无 sources/URL，路径 code-analysis/reverse/linux 合法，affected_versions 无通用产品版本保持空。dedup 无同链（既有卡为依赖顺序/构造器顺序/符号顶替等不同机制）。未验证点：卡片步骤4“扩展 .dynamic filesz/memsz”为通用做法概括，原文未展示该步具体操作。'
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-elf-dt-needed-dependency-autoload/
draft: false
kb_aliases:
- DT_NEEDED 注入
- ELF 感染注入
- so 依赖注入
- libGame.so 自动加载
- 动态段新增依赖
- 外挂 so 随主库加载
---

## 一句话结论

对 ELF 主库（案例为 Android 游戏 `libUE4.so`），在动态段的字符串表尾部追加恶意 so 的名字并把一条 `DT_NEEDED` 指向它后，系统 linker 加载主库时会把它当作合法依赖递归加载并执行其 `.init_array` 构造函数——攻击者无需修改入口点或加载器，外挂/恶意代码就随游戏启动自动运行；抽掉该 so 时启动直接报 `library "libGame.so" not found: needed by .../libUE4.so`。

## 原理

- **动态段即加载清单**：linker 解析 PT_DYNAMIC 段，`DT_STRTAB` 指向字符串表、`DT_STRSZ` 为其长度；每条 `DT_NEEDED` 的 `d_val` 是字符串表内偏移，即依赖库文件名。
- **递归加载**：linker 为主库构建 LoadTask 时遍历 `DT_NEEDED`，对每个依赖再建任务递归加载；新增一条 `DT_NEEDED` 等于让 linker 主动 `dlopen` 攻击者的 so。
- **构造函数在加载期执行**：被加载 so 的 `.init_array` 在加载时运行。本例外挂 `libGame.so` 的构造函数（经 CFF 混淆的 `sub_27F0`）里 `pthread_create` 起线程执行外挂主逻辑 `main_hack`，与游戏主逻辑并行。
- **修改点最小化**：把新库名写入字符串表末尾（`DT_STRTAB + DT_STRSZ` 即其末尾，案例中 14735268 + 39203051 = 53938319 处可追加），再新增/改写一条 `DT_NEEDED` 并使 `.dynamic` 容纳新条目；不改代码段与入口，`readelf -d` 中新增项与 `libz.so`、`libc++_shared.so` 等正常依赖同列。
- **加载顺序保证**：依赖在主库自身初始化前完成加载，外挂即使要用主库符号也成立（本例外挂自行解析 `/proc/self/maps` 找 `libUE4.so` 基址，不依赖符号导出）。

## 触发条件

- 攻击者能重打包/分发应用安装包（APK 的 `lib/arm64-v8a/` 内同时放入被篡改主库和恶意 so）；若篡改已安装文件则需 root。
- 系统 linker 正常按 `DT_NEEDED` 递归解析依赖（Android bionic 与 glibc 均如此）。
- 应用没有签名/文件完整性校验，或校验可被绕过（二次打包、破解分发渠道）。
- 无需修改内核、无需 ptrace 注入，常规权限即可运行。

## 利用步骤

1. `readelf -d libUE4.so` 查看现有 NEEDED 列表与 dynamic 段条目数（案例 36 条）。
2. 读 PHT 中 `p_type=PT_DYNAMIC` 元素，取其中 `DT_STRTAB`（字符串表偏移）与 `DT_STRSZ`（长度），相加得字符串表末尾地址。
3. 在字符串表末尾追加 `libGame.so\0`，相应增大 `DT_STRSZ`；若空间受限可覆盖废弃字符串。
4. 新增一条 `DT_NEEDED` 条目（扩展 `.dynamic`/PT_DYNAMIC 的 filesz/memsz），其 `d_val` 指向新字符串偏移。
5. 把 `libGame.so` 放入与主库同目录的 APK lib 路径；恶意逻辑写在 `.init_array` 构造函数（起线程等待游戏逻辑地址就绪）。
6. 验证：`readelf -d libUE4.so | grep libGame` 出现 NEEDED 项；删除 `libGame.so` 后启动报 `UnsatisfiedLinkError: dlopen failed: library "libGame.so" not found: needed by .../libUE4.so`。

## PoC

```text
# 篡改后的动态段（readelf -d 输出节选）
Dynamic section at offset 0xac597a0 contains 36 entries:
  (NEEDED)   Shared library: [libc.so]
  (NEEDED)   Shared library: [libz.so]
  (NEEDED)   Shared library: [libplaycore.so]
  (NEEDED)   Shared library: [libGame.so]      <-- 注入的依赖
  (SONAME)   Library soname: [libUE4.so]

# 缺失注入 so 时的加载失败（证明注入的 NEEDED 生效）
java.lang.UnsatisfiedLinkError: dlopen failed: library "libGame.so" not found:
  needed by /data/app/~~...==/com.ACE2025.Game-...==/lib/arm64/libUE4.so
```

```c
// 外挂 so 的加载即执行入口（构造/init_array 内）
v0 = pthread_create(&newthread, 0LL, (void *(*)(void *))main_hack, 0LL);
```

## 变体与关联

- **同类 ELF 手术**：[[code-analysis-reverse-linux-elf-pt-note-to-load-injection]]（PT_NOTE→PT_LOAD 注入 shellcode）、[[code-analysis-reverse-linux-elf-text-padding-parasite]]（文本段寄生）、[[code-analysis-reverse-linux-elf-self-got-read-memfrob-hijack]]（GOT 自劫持）、[[code-analysis-reverse-linux-ifunc-symbol-hijack-resolver]]（IFUNC 注入）。
- **依赖顺序类**：[[pentest-privilege-escalation-dt-needed-symbol-order-hijack]] 讲同名符号按 NEEDED 顺序裁决，不是新增依赖；本卡是「新增一个恶意依赖」。
- **环境变量类**：LD_PRELOAD/LD_LIBRARY_PATH 需要可控启动环境；DT_NEEDED 写进安装包后随应用启动必然生效，且可作持久化后门加载点。
- **Android 场景**：重打包游戏/应用把外挂 so 设为依赖，是手游外挂常见装载方式；同类也可用于把加固壳的 so 变成依赖。

## 检测与防御

- **依赖基线比对**：`readelf -d` 对照官方版本，检查 NEEDED/SONAME 列表与 `.dynamic` 条目数；字符串表尾部出现非常规 `.so` 名、`DT_STRSZ` 异常增大均是痕迹。
- **安装包完整性**：APK 签名校验与防重打包（v2/v3 签名、Play Integrity）；启动时校验 lib 目录各 so 哈希。
- **运行时**：审计非官方路径 so 加载与 `.init_array` 中创建线程的行为；反作弊扫描进程模块列表。
- **应急**：与官方主库做字节差分即可快速确认注入点（字符串表与 dynamic 段差异）。
