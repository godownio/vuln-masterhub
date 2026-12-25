---
id: code-analysis-dynamic-fuzzing-corpus-distillation-static-int3-debugger-amortized-coverage
title: 闭源 GUI 目标语料库蒸馏的覆盖率测量：静态给磁盘二进制所有基本块打 0xcc，自定义调试器收 int3 记录命中并同时还原内存与磁盘原字节（首轮 16s/48323 断点 → 之后 ~1.5s），8 万 PDF 蒸馏成 220 个
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: corpus-distillation-static-int3-patch-custom-debugger-amortized-coverage
tags:
- fuzzing
- corpus-distillation
- coverage
- int3
- breakpoint
- debugger
- closed-source
- windows
- amortized
- pdf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1282
  verified_at: '2026-12-15T03:09:58+08:00'
  notes: 已对照原文全文与 6 个图片资源（含 04.gif 抽帧）核对：Vanilla 1.5s vs DynamoRIO 6.4s、1778291 基本块、首轮 16s/48323 断点→2s/2212→~1.5s、8 万 PDF→220（1.5 天）、43 崩溃/3 ZDI（7423/7353/7073）、Acrobat Reader/PowerPoint/FoxitReader 测试均与原文一致；无组件版本，affected_versions 留空正确。dedup 其余候选均 new，非重复。
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-corpus-distillation-static-int3-debugger-amortized-coverage/
draft: false
kb_aliases:
- 语料库蒸馏
- corpus distillation
- 静态 int3 覆盖率
- 0xcc 断点覆盖率
- 自定义调试器覆盖率
- 断点还原摊销
- 闭源目标覆盖率测量
- DynamoRIO 开销过大
---

## 一句话结论

语料库蒸馏需要逐个输入测基本块覆盖率，但闭源目标用 DynamoRIO 等动态二进制插桩（DBI）开销太大（FoxitReader 1.5s → 6.4s，多出约 5 秒）；于是静态把磁盘二进制**所有基本块首字节改成 0xcc**，自写调试器接住 int3 记录命中，并立刻把原字节**同时写回进程内存和磁盘文件**（IP 减 1 后恢复执行）——首次迭代最慢（16s，命中 48323 个断点），之后绝大多数断点已被还原不再触发（第 2 次 2s / 2212 个，第 3 次起 ~1.5s），从而把爬来的 8 万份 PDF 蒸馏成 220 个覆盖去重样本（约 1.5 天），再用这批种子 fuzz 两个月发现 43 个独特崩溃（3 个报 ZDI）。

## 原理

- **语料库蒸馏**：对每个候选输入测基本块覆盖，若它只覆盖了此前输入已覆盖的基本块就丢弃；目标是让语料尽可能覆盖代码且不冗余：
  ```
  corpus = []
  for input in inputs:
      new_blocks = execute(program, input) - covered
      if new_blocks:
          corpus.append(input); covered |= new_blocks
  ```
- **为什么不用 DBI**：无源码时 DBI（如 DynamoRIO drcov）是唯一能测覆盖率的手段，但每基本块都插桩开销大（实测 FoxitReader：Vanilla 1.5s，DynamoRIO 6.4s，接近 5 秒额外开销），逐文件蒸馏 8 万 PDF 不可接受。
- **静态 int3 打点 + 自定义调试器**：对目标磁盘二进制每个基本块首字节写 0xcc（FoxitReader 共 1778291 个基本块）。执行到任意基本块 → 触发 int3 异常；调试器捕获后将原字节覆盖回去（**内存与磁盘上的二进制都还原**，IP 回退 1 字节重新执行该指令），并把该块记录为已命中。这样每个断点只会命中一次。
- **为什么摊销后开销小**：首次迭代要把命中的断点走一遍异常处理（FoxitReader 16s，48323 个断点）；但命中过的块内存/磁盘都已是原字节，第二轮只剩 2212 个断点（2s），第三轮起剩很少断点（~1.5s，与原生速度相当）。之后依然能观测"新访问的基本块"（未命中的断点还在）。
- **效果与产物**：爬虫收集 80000 个 PDF → 约 1.5 天蒸馏为 220 个"独特"PDF → 以此 fuzz 约 2 个月，43 个独特崩溃（其中 3 个上报 ZDI：ZDI-CAN-7423 Foxit Reader 解析越界读 → RCE，ZDI-CAN-7353 / ZDI-CAN-7073 越界读 → 信息泄露）；该方法在 Adobe Acrobat Reader、PowerPoint、FoxitReader 上均运行正常。
- **与退出检测配合**：需要让查看器在完整解析后退出（见关联卡 exit instrumentation），才能以一次运行判定"有覆盖/崩溃"。

## 触发条件

- 闭源二进制（百万级基本块）要做语料库蒸馏或覆盖率测量，DBI 开销不可接受。
- 能枚举目标全部基本块起始地址（反汇编/IDA 脚本或类似）。
- 有能读写目标进程内存与磁盘文件的自定义调试器环境（Windows 调试 API / WinDbg 引擎等）。
- 注意：每次迭代尽量起新进程（同一进程多次运行同一输入时，磁盘上被打断点但内存已还原的字节需另管）。

## 利用步骤

1. 枚举目标全部基本块首地址，备份原始字节，把磁盘镜像中每个基本块首字节静态改为 0xcc。
2. 写自定义调试器：捕获 int3 → 由地址反查命中的基本块 → 记入本次 trace 集合 → 把原字节写回进程内存并把磁盘镜像的该字节还原 → `IP -= 1`（回退被替换的指令）→ 继续执行。
3. 每次迭代起新进程跑一个输入（可配合 exit instrumentation 让 GUI 进程结束），收集 trace 的基本块集合。
4. 蒸馏：逐个输入比较与已选语料覆盖集合，只把引入新基本块的输入加入 corpus（原文 80000 → 220，约 1.5 天）。
5. 用蒸馏后的语料做 fuzz（崩溃输入入库并按栈/类型归并 → 43 个独特崩溃，3 个 ZDI 报告）。

## PoC

原文未附完整代码；流程示意：

```python
# 1) 静态打点
orig = {}
for bb in all_basic_blocks(binary):
    orig[bb] = read_byte(binary, bb)
    write_byte(binary, bb, 0xCC)

# 2) 调试器循环
on_int3:
    bb = lookup(ip)
    trace.add(bb)
    write_proc_mem(ip, orig[bb])   # 内存还原
    write_file(binary, bb, orig[bb])  # 磁盘还原 -> 下次起进程不再触发
    ip -= 1
    continue

# 3) 蒸馏
seen = set(); corpus = []
for f in inputs:
    cov = run_and_collect(f)
    if cov - seen:
        corpus.append(f); seen |= cov
```

性能实测（原文）：首次 16s（48323 个断点命中）；第二次 2s（2212 个）；第三次及后 ~1.5s（非常少断点）。FoxitReader 基本块总数 1778291。

## 变体与关联

- **DBI 替代**：DynamoRIO drcov 轨迹（见 [[code-analysis-dynamic-fuzzing-viewer-exit-instrumentation-last-basic-block-patch]]）适合单次/少量测量；大规模蒸馏时改此静态断点法。
- **同族方法**：[[code-analysis-dynamic-fuzzing-homebrew-breakpoint-coverage-fuzzer]] 也是"IDA 导出基本块 + 调试器断点覆盖率"思路，但它不用磁盘静态 patch、不还原磁盘，每次执行都重打所有断点，吞吐低。
- **结果**：Foxit Reader 三个 ZDI（越界读），说明该语料蒸馏 + 最小化确实提高了 fuzz 效率。
- **局限**：基本块数量越多首次迭代越慢；改磁盘文件需要可写副本；对自修改/多层加载模块要分别处理。

## 检测与防御

- 属 fuzz 方法论。防御视角：此类方法只在离线样本上操作；软件方应通过内存安全修复/DFI 等降低漏洞面，启用 ASLR/DEP 只提高利用成本不阻止发现。
- 工程注意：磁盘还原是关键（否则每次迭代都触发同样异常，退化为 DBI 级开销）；int3 处理完要把 IP 回退到被替换指令的原地址（x86 上 int3 异常报告的 IP 是断点之后 1 字节）。
