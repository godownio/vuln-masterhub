---
id: code-analysis-reverse-angr-symbolic-exec-c2-protocol-buffer-constraint-recovery
title: 用 angr 符号执行反推恶意软件 C2 通信协议：把响应缓冲区符号化为 160-bit BVS，blank_state 从命令分发函数入口 explore(find=各功能分支地址, avoid=默认分支)，由约束解还原触发每个功能的响应字节
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: angr-symbolic-exec-c2-response-buffer-constraint-recovery
tags:
- reverse
- angr
- symbolic-execution
- constraint-solving
- malware
- c2-protocol
- binary-analysis
- elf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1464
  verified_at: '2026-12-21T08:37:25+08:00'
  notes: 已对照原文与图 01/04/05 核对：START_ADDR=0x0804844d、AVOID_ADDRS=[0x804861d]、FIND_ADDRS 10 项地址与名称、BUFF_ADDR=0x804a040、BVS("c2_resp",20*8,uninitialized=True)、explore(find,avoid,num_find) 脚本均与原文图一致；borrar_fichero 输出字节与 [159:128]=0x64bbe900、[127:96] 三条约束(!=0xaff80c17/!=0xc6e6ef6b/==0x1f01d4d4)、[95:64]=0x6e0978af 及 bash_root 约束节选均与图 05 一致（已修正原卡遗漏一个 D4 字节的输出节选，并修正译稿措辞归属）；为可复用的符号执行反推 C2 协议方法卡，非纯工具安装/API 教程；恶意样本为原文虚构 RAT，无真实 C2 域名/IP；未在本地复跑脚本。
url: /docs/code-analysis/reverse/code-analysis-reverse-angr-symbolic-exec-c2-protocol-buffer-constraint-recovery/
draft: false
kb_aliases:
- angr 符号执行 通信协议
- angr 恶意软件协议分析
- angr C2 响应缓冲区 BVS
- angr explore find avoid 约束求解
- 符号执行反推 C2 协议
- angr malware protocol reversing
---

## 一句话结论

当恶意样本无法动态分析（C2 基础设施已下线/样本被隔离）时，可以不靠调试器逐条试命令：用 angr 把 C2 响应缓冲区设成符号变量（`state.se.BVS("c2_resp", 20*8, uninitialized=True)` 并 `memory.store` 到缓冲区地址），`blank_state` 从命令分发函数 `exec_order` 入口出发 `simgr.explore(find=各功能分支地址, avoid=默认分支)`——每个功能分支（创建/删除文件、创建/删除文件夹、读写文件、bash_root 等）解出的状态里，即可拿到触发该功能所需响应的具体字节与路径约束，从而还原整份 C2 协议。

## 原理

- **问题**：样本只有编译后的二进制（无源码）；程序行为完全由 C2 命令遥控；无法起伪装服务器逐条试，只能静态去啃上千行分支代码，耗时而困难。
- **符号执行思路**：不变量化输入，而是把"服务器响应缓冲区"当成符号输入（`BUFF_ADDR`），让 angr 在 `exec_order` 内按分支条件求解：对每个想抵达的目标分支（`find`），求解器返回一组能让程序走到该地址的缓冲区取值——这就是该命令应满足的协议字段。
- **示例样本结构**（原文为虚构 RAT）：`call_home` 收到 C2 命令后存入全局变量 `c2_resp` 结构（原文：20 字节 = 5 个 int，`num_bytes_struct = 20`），`exec_order` 依 `c2_resp` 各字段分派操作；字段常量里掺入随机值干扰分析。
- **需先确定的 4 个地址**（原文）：
  1. 目标代码从哪里开始 → `START_ADDR = 0x0804844d`（`exec_order` 入口）；
  2. 到哪里结束 / 回避 → `AVOID_ADDRS = [0x804861d]`（划分路径范围，避免分析无用路径）；
  3. 要抵达哪些位置 → `FIND_ADDRS`（各功能分支入口，如 0x08048483 `crear fichero`、0x08048505 `borrar fichero`、0x080485ed `bash_root` 等）；
  4. 哪些变量可控 → `BUFF_ADDR = 0x804a040`（C2 响应缓冲区）。
- **输出**：explore 找到的状态里，`print_results` 打印该分支处的缓冲区取值（"答案字节"）及路径约束（claripy 的 `<Bool Reverse(c2_resp_0_160[159:128]) == 0x64bbe900>` 等）。angr 按位编号，160-bit 的缓冲区以高位索引 `c2_resp_0_160[159:128]` 表示第一个 DWORD。
- **约束解读**：以 `borrar_fichero`（删除文件）为例——`c2_resp_0_160[159:128] == 0x64bbe900`（原文据 C 源码称该字段为文件系统类命令 `T_FILESYSTEM`；原文译稿写作"第四个 DWORD"）；`[127:96]` 字段（对应 `fs_order`，原文译稿称"第三个字节"）有三条约束：`!= 0xaff80c17`（FSO_CREATE）、`!= 0xc6e6ef6b`（FSO_WRITE）、`== 0x1f01d4d4`（FSO_DELETE，只有第三条是取值约束，前两条是符号执行避免走进 CREATE/WRITE 分支留下的约束）；`[95:64]` 字段必须等于 `0x6e0978af`。从解出的字节即可解释协议字段含义。
- **产出**：理解协议后可获得新 IOC、搭建伪装成 C2 的服务器、实时改示例缓冲区直接观察功能，等等。

## 触发条件

- 有可被符号化的目标函数（原文为 x86 32 位 ELF `a.out` 里的 `exec_order`），其输入（C2 响应缓冲区）位于固定内存地址；
- 能静态定位：函数入口地址、各功能分支入口地址（`find`）、要回避的地址、缓冲区地址与长度；
- 有 angr 环境（`angr.Project(...)` 加载，`load_options={"auto_load_libs": False}` 避免库加载噪声）；
- 样本能由 angr 仿真跑通相关路径（无强反符号执行/超长循环等）。

## 利用步骤

1. 编译/拿到样本（原文用 C 源码编译出的 `a.out`），用反汇编（原文图 01）与 CFG（图 02/03）确认分派函数 `exec_order` 的结构：入口 `0x0804844d`、各分支比较与目标地址、缓冲区 `0x804a040`。
2. 在 angr 脚本里填 4 个常量：`START_ADDR=0x0804844d`、`AVOID_ADDRS=[0x804861d]`、`FIND_ADDRS={功能分支地址→名字}`（10 项）、`BUFF_ADDR=0x804a040`。
3. `proj = angr.Project('a.out', load_options={"auto_load_libs": False})`；`init_state = proj.factory.blank_state(addr=START_ADDR)`。
4. 符号化缓冲区：`c2_resp = init_state.se.BVS("c2_resp", 20*8, uninitialized=True)`；`init_state.memory.store(BUFF_ADDR, c2_resp)`。
5. `sm = proj.factory.simgr(init_state)`；`expl = sm.explore(find=FIND_ADDRS.keys(), avoid=AVOID_ADDRS, num_find=len(FIND_ADDRS))`。
6. 打印每个找到状态的缓冲区字节与约束（`print_results(expl)`）：得到能触发各功能的响应样本，并据约束（DWORD 相等/不等）解释协议字段。

## PoC

```python
START_ADDR = 0x0804844d          # 1. 目标代码从哪开始（exec_order 入口）
AVOID_ADDRS = [0x804861d]        # 2. 回避地址

FIND_ADDRS = {                   # 3. 要抵达的功能分支地址
    0x08048483: "crear fichero",
    0x080484ad: "crear carpeta",
    0x080484d3: "escribir fichero",
    0x08048505: "borrar fichero",
    0x0804852f: "borrar carpeta",
    0x08048565: "leer fichero",
    0x0804858f: "leer carpeta",
    0x080485ca: "bash_actual",
    0x080485ed: "bash_root",
    0x08048610: "crear_usuario",
}

BUFF_ADDR = 0x804a040            # 4. C2 响应缓冲区

proj = angr.Project('a.out', load_options={"auto_load_libs": False})
init_state = proj.factory.blank_state(addr=START_ADDR)

num_bytes_struct = 20            # 5 int * 4 bytes
c2_resp = init_state.se.BVS("c2_resp", 20*8, uninitialized=True)
init_state.memory.store(BUFF_ADDR, c2_resp)

sm = proj.factory.simgr(init_state)
expl = sm.explore(find=FIND_ADDRS.keys(), avoid=AVOID_ADDRS, num_find=len(FIND_ADDRS))
print_results(expl)
```

```text
# 原文输出节选：borrar_fichero @ 0x80485050
0000000: 00 E9 BB 64 D4 D4 01 1F AF 78 09 6E 00 00 00 00
0000010: 00 00 00 00
Constraints:
<Bool Reverse(c2_resp_0_160[159:128]) == 0x64bbe900>
<Bool Reverse(c2_resp_0_160[127:96]) != 0xaff80c17>
<Bool Reverse(c2_resp_0_160[127:96]) != 0xc6e6ef6b>
<Bool Reverse(c2_resp_0_160[127:96]) == 0x1f01d4d4>
<Bool Reverse(c2_resp_0_160[95:64]) == 0x6e0978af>

# bash_root @ 0x80485ed0 的约束（节选）
<Bool Reverse(c2_resp_0_160[159:128]) == 0xee697065>
<Bool Reverse(c2_resp_0_160[31:0]) == 0xfe42ed2b>
```

## 变体与关联

- 同域 angr 卡：[[code-analysis-vuln-discovery-angr-alloc-free-hook-double-free-uaf-detection]]（hook malloc/free 查 double free/UAF）、[[code-analysis-vuln-discovery-angr-stack-frame-restore-multi-overflow]]；[[binary-pwn-angr-symbolic-aeg-buffer-overflow-constraint-solve]]（angr 符号执行做 pwn 约束求解）。
- 相关方法论：[[code-analysis-reverse-record-file-pattern-interval-kaitai-struct-field-inference]]（私有文件格式按字段语义反推）、[[code-analysis-reverse-windows-seh-exception-logic-jump-z3-serial]]（z3 约束求解逆向）。
- 变体/延伸：把 `find` 换成各分支后即得多条协议样本；约束里的 `!=` 项是避免走进其他功能分支产生的副产物；原文还在 C 源码里把常量掺入随机值提高分析难度（可用 4 个地址 + 约束解反向消除）。
- 边界：符号执行对间接跳转、间接调用、循环和强反符号执行敏感；原文样本是简单的 C 程序，真实恶意软件需配合 hook/simprocedure、路径裁剪或分片符号化。

## 检测与防御

- 检测（对防守方/威胁猎手）：这是分析手段，无需在样本侧检测；可在恶意样本分析流程里以「angr + 符号化 C2 缓冲区 + find/avoid」作为自动化协议还原的常规步骤。
- 防御（对恶意软件开发者的对抗视角，仅供理解）：符号执行怕环境依赖、间接控制流、复杂循环与反符号执行；但在分析者侧，多数样本仍可先定位分派函数再做分段符号化。
- 说明：原文为西班牙安全博客文章的中文翻译（原文为虚构 RAT 示例），未提供真实恶意样本与完整 print_results 脚本；当前卡按原文图 04/05 的 angr 脚本与输出整理，未在本地复跑。
