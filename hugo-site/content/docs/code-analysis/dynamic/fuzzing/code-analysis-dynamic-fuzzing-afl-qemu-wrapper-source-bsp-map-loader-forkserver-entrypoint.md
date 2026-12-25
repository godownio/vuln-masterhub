---
id: code-analysis-dynamic-fuzzing-afl-qemu-wrapper-source-bsp-map-loader-forkserver-entrypoint
title: AFL QEMU 模式 fuzz CS:GO 地图解析：自写 wrapper 链 engine.so 调 DedicatedMain 初始化后 patch NET_CloseAllSockets 重入 + forkserver，AFL_ENTRY_POINT/AFL_INST_LIBS 覆盖共享库，输入须 .bsp 结尾、BSP 裁到 16K 提速 5 倍
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: afl-qemu-wrapper-engine-map-loader-forkserver-entrypoint-bsp-minify
tags:
- afl
- fuzzing
- qemu-mode
- harness
- forkserver
- entry-point
- shared-library
- game-engine
- bsp
- seed-minimization
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:22:00+08:00'
  notes: 已对照原文与图 01/02 核对：wrapper 5 动作（DedicatedMain→patch NET_CloseAllSockets 跳回 startpoint→forkserver→GetModelForName→退出）、AFL 三处补丁（.bsp 后缀、AFL_ENTRY_POINT、fork 超时乘数）、AFL_INST_LIBS=1、srcds_linux 启动命令、mini_bsp.py 300K→16K 与 5 倍提速、Valgrind Invalid write 分流命令、3 栈+5 堆漏洞结论、面板数字（591 paths/95 crashes/39.23 exec/s；21 天 9084 paths/1490 crashes/171 hangs/50.54 exec/s）均与原文及截图一致；未运行 fuzz
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-afl-qemu-wrapper-source-bsp-map-loader-forkserver-entrypoint/
draft: false
kb_aliases:
- AFL QEMU wrapper fuzz 游戏引擎
- bspfuzz
- CModeLoader::Map_LoadModel
- CModelLoader::GetModelForName
- AFL_ENTRY_POINT
- AFL_INST_LIBS
- BSP 地图瘦身
- 游戏地图解析 fuzz
---

## 一句话结论

CS:GO 的地图（BSP）解析在共享库 `engine.so` 里，正常走 `srcds_linux` 启动并加载一张图要 15 秒以上，无法直接 fuzz；可行做法是写一个链接 `engine.so`/`dedicated.so`/`libtier0.so` 的 C++ wrapper：先调 `DedicatedMain` 启动引擎，再 patch `engine.so` 的 `NET_CloseAllSockets` 让执行流跳回 `startpoint()` 重入，调用 `forkserver()` 后直接调 `CModelLoader::GetModelForName(argv[1])` 解析传入的 `.bsp` 并尽快退出；fuzz 用 AFL 的 QEMU 模式（`-Q`），以 `AFL_ENTRY_POINT=<forkserver 符号地址>` 把 fork server 起点挪到初始化之后、`AFL_INST_LIBS=1` 让共享库也被插桩，并给 AFL 打补丁强制输入文件名以 `.bsp` 结尾、等 fork 时放大超时乘数；再把 Hammer 导出的 ~300K BSP 裁剪到 16K 以内（结构仍合法、`Map_LoadModel` 可加载），约 40–50 exec/s/线程，长期跑出 1490 个 unique crash。

## 原理

- **攻击面**：BSP（binary space partition）是 Source 引擎的地图文件格式，服务器和客户端都要解析地图的一部分；客户端切换地图时会从服务器下载地图文件，所以这是一条远程攻击面。两端共享的最外层解析入口是 `CModeLoader::Map_LoadModel`（原文写法）；2007 年泄露的 Source 引擎源码让逆向/符号化容易得多，解析器整体变化不大、几乎没有安全修补。
- **为什么不能直接对 srcds 跑**：`srcds_linux` 启动 + 加载一张图 ≈15 秒，而 fuzz 需要每秒几十次执行。forkserver 的核心思想是把一次性的重初始化挪到 fork 之前：父进程保持“引擎已初始化”的暖状态，每个测试用例从 fork 出来的子进程只跑解析函数。
- **wrapper 的五个动作（原文）**：
  1. 调 `DedicatedMain`（`srcds_linux` 的入口）启动一个服务器；
  2. patch `engine.so` 里的 `NET_CloseAllSockets`，让它重新跳到 `startpoint()` 重入（避免走正常收尾/退出路径）；
  3. 调 `forkserver()`；
  4. 调 `CModelLoader::GetModelForName` 按文件名加载地图；
  5. 以最快速度退出。
- **AFL QEMU 模式接管**：无源码二进制用 `-Q`（`afl-qemu-trace` 用户态仿真 + 基本块翻译插桩）；`AFL_INST_LIBS=1` 让 QEMU 模式连共享库（`engine.so`）一起插桩，否则覆盖率只来自 `bspfuzz` 主程序；`AFL_ENTRY_POINT` 是作者给 AFL 打的补丁（在 QEMU 部分解析），用于指定 fork server 起始基本块——QEMU 模式默认从程序入口建立 fork server，而这里引擎初始化在前、forkserver 在后，必须把起点指到 `forkserver` 符号所在基本块（`nm bspfuzz | grep forkserver` 取地址）。
- **输入约定与超时**：`GetModelForName` 按扩展名识别地图，输入文件必须 `.bsp` 结尾，所以给 AFL 打补丁保证传给 wrapper 的测试文件名带 `.bsp`；同时加大等 fork 阶段的 timeout 乘数，避免引擎初始化耗时被误判成 hang。
- **种子瘦身（输入大小非常关键）**：Hammer 画的最简单地图也有 ~300K，主要是未压缩的模型数据；`mini_bsp.py` 按 lump 目录丢掉解析器不会用到的数据、保持文件结构/偏移完整，得到 <16K 的 BSP，仍能被 `Map_LoadModel` 加载（已不能被完整客户端加载）。300K→16K 带来约 5 倍的执行速度提升。
- **crash 分流与定位**：先用基于 core 的调用栈去重；再对每个样例跑 Valgrind，`grep 'Invalid write'` 把“写”崩溃从纯越界读等无趣崩溃里挑出来；关 ASLR（`kernel.randomize_va_space=0`）让同一崩溃地址唯一可复现，记录各库基址后把地址换算成“库+偏移”，再借 2007 泄露源码与头文件（types.h）符号化逆向。所有 PoC 还在 Windows 客户端上复现——共享代码，bug 在 Linux 服务器与 Windows 客户端都能触发。
- **产出**：作者称 3 天内在 `csgo.exe` 中找到并分析了 3 个远程可用的栈相关、5 个堆相关内存损坏；面板截图显示 8 核 5 分钟实例 591 paths / 95 unique crashes / 39.23 exec/s，长期实例 21 天 9084 paths / 1490 unique crashes / 171 unique hangs / 50.54 exec/s。

## 触发条件

- Linux x86_64；有 CS:GO dedicated server 的 Linux 文件（`srcds_linux`、`engine.so`、`dedicated.so`、`libtier0.so` 等）。
- 能按版本对齐偏移 patch `engine.so` / `libtier0.so`；AFL 已构建 QEMU 模式；能修改 AFL（支持 `AFL_ENTRY_POINT`、`.bsp` 后缀与超时乘数补丁）。
- 至少一个能被 `Map_LoadModel` 加载的合法 `.bsp` 种子；多核机器可多实例并行（原文 8 核 Ryzen 7 1800X 约 50 exec/s/线程，远低于 100 exec/s 的目标）。
- 研究侧前提：有权对目标做安全研究（自有样本/授权），仅用于授权测试。

## 利用步骤

1. 安装 dedicated server，确认地图路径为 `csgo/maps/test.bsp`；先跑一次 srcds 验证地图能加载（15 秒以上，仅作验证）。
2. 取合法 BSP（Hammer 画一张最简单的地图），用 `mini_bsp.py` 删掉无用 lump 但保留结构与 `Map_LoadModel` 需要的 lump，压缩到 <16K，作为种子。
3. 写 wrapper `main.cpp`：链接 `engine.so`/`dedicated.so`/`libtier0.so`，按「`DedicatedMain` → patch `NET_CloseAllSockets` 跳回 `startpoint()` → `forkserver()` → `CModelLoader::GetModelForName(argv[1])` → 退出」编排。
4. 用 `patch.py` 按当前服务器版本修正 `engine.so` 与 `libtier0.so` 的偏移。
5. 给 AFL 打补丁：输入文件名强制 `.bsp` 结尾；解析 `AFL_ENTRY_POINT` 并据此设置 QEMU 模式的 fork server 入口；等待 fork 时放大 timeout 乘数。
6. 设置环境并运行：`AFL_ENTRY_POINT=$(nm bspfuzz |& grep forkserver | cut -d' ' -f1)`、`AFL_INST_LIBS=1`、`afl-fuzz -m 2048 -Q -i fuzz/in -o fuzz/out -- ./bspfuzz @@`；用 `run_afl.sh` 起多进程。
7. 分流（见关联卡）：`triage.sh` 按调用栈去重 → `valgrind.sh` 逐样例跑 Valgrind → `egrep 'Invalid write'` 提取写崩溃 → 关 ASLR 后按库基址算偏移、用泄露源码符号化 → 在 Windows 客户端复现验证。

## PoC

原文未贴 wrapper 源码（在作者仓库），5 个动作的最小化伪代码：

```cpp
// bspfuzz 主体（按原文 5 个步骤）
DedicatedMain(...);                                  // 1. 启动引擎（srcds_linux 入口）
patch(NET_CloseAllSockets, jmp startpoint);          // 2. 重入，避免正常收尾/退出
forkserver();                                        // 3. AFL fork server 起点（AFL_ENTRY_POINT）
CModelLoader::GetModelForName(argv[1]);              // 4. 解析输入的 .bsp
_exit(0);                                            // 5. 尽快退出
```

```bash
# 先用服务器验证地图能被加载（约 15 秒以上，不能直接拿来 fuzz）
$ LD_LIBRARY_PATH=`pwd`/bin ./srcds_linux -game csgo -console -usercon \
      +game_type 0 +game_mode 0 +mapgroup mg_active +map test \
      -nominidumps -nobreakpad

# 启动 AFL（QEMU 模式）
$ export AFL_ENTRY_POINT=$(nm bspfuzz |& grep forkserver | cut -d' ' -f1)
$ export AFL_INST_LIBS=1
$ afl-fuzz -m 2048 -Q -i fuzz/in -o fuzz/out -- ./bspfuzz @@
```

```bash
# crash 分流：关 ASLR、按调用栈去重、Valgrind 只留 Invalid write
$ sudo sysctl -w kernel.randomize_va_space=0
$ cd /path/to/bspfuzz/triage
$ ./triage.sh
$ ./valgrind.sh
$ egrep 'Invalid write' -A1 valgrind/* | egrep at | perl -n -e '/.*at (0x[^:]+)/ && print "$1\n";'
```

## 变体与关联

- 基础：[[code-analysis-dynamic-fuzzing-afl-stdin-qemu-modes-ui-metrics]]（AFL `-Q` 与面板指标）；[[code-analysis-dynamic-fuzzing-afl-llvm-runtime-forkserver-persistent-deferred]]（forkserver 协议与 deferred 模式）。
- 内层函数 harness 对照：[[code-analysis-dynamic-fuzzing-afl-unicorn-context-dump-hook-bypass-inner-parser]]（afl-unicorn 仿真内层函数）、[[code-analysis-dynamic-fuzzing-ida-loader-no-disk-file-io-harness]]（无盘快照 harness）、[[code-analysis-dynamic-fuzzing-afl-network-server-persistent-shim]]（persistent 改造）。
- 本方法挖出的示例 bug：[[code-analysis-vuln-discovery-pattern-source-engine-bsp-displacement-numdisplacements-heap-overflow]]（CVirtualTerrain::LevelInit 堆溢出）。
- crash 分流：[[code-analysis-dynamic-fuzzing-afl-qemu-crash-triage-valgrind-invalid-write-aslr-off]]。
- 变体：其他“初始化极重、解析逻辑在共享库”的闭源目标（游戏客户端/服务器共用的地图、模型、资源加载器）可套用同一思路——wrapper 直调目标函数 + 在初始化之后放 forkserver（`AFL_ENTRY_POINT`）；对结构化格式先做结构感知裁剪以减小输入、提升执行速度。

## 检测与防御

- **研发/厂商侧**：解析器中的 `Assert` 在 release 构建会被去掉，长度/count 一致性校验必须写成运行时检查；对客户端从服务器下载的地图做完整性校验；构建时启用 ASLR（并对所有模块启用）与 CFG/DEP；在 CI 中用带 Sanitizer 的解析器 harness 做发布前 fuzz。
- **研究侧**：仅对授权目标运行；wrapper/patch 与服务器版本绑定，版本升级后偏移需重算；QEMU 模式下共享库覆盖率依赖 `AFL_INST_LIBS`，漏配会低估覆盖；输入保留 `.bsp` 后缀是与目标解析逻辑的契约。
- **检测（蓝队/平台侧）**：对崩溃/异常上报做聚类可暴露 fuzz 产生的崩溃热点；对畸形地图（lump 大小异常、缺失 lump）做沙箱预解析。
