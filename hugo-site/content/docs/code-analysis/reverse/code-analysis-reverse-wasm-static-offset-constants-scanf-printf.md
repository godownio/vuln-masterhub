---
id: code-analysis-reverse-wasm-static-offset-constants-scanf-printf
title: Wasm 静态分析：wasm2c 转 C + gcc -c 不链接 → IDA 反编译，配合数据段 0x400 数值偏移定位字符串/常量、识别 scanf/printf 与 success/fail 串
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: wasm-static-wasm2c-obj-ida-data-segment-offset-analysis
tags:
- wasm
- webassembly
- reverse
- static-analysis
- wasm2c
- wabt
- ida
- ctf
- data-segment
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1318
  verified_at: '2026-12-16T01:43:44+08:00'
  notes: 已对照原文与 5 张图核对：wasm2wat/wasm2c+gcc -c 不链接（配 wasm-rt.h/wasm-rt-impl.c/h）+IDA 反编译、数据段 0x400 起、success/failure 串 0x4D5/0x4DD、f24 取字节 -66、_authenticate 分支均与原文及图 01（IDA 反编译 _authenticate 含 0x4D0/0x4D4）03（wasm.c 中 data_segment_data_0 常量数组）02（0x6240 行 uccess.failure）一致；图 04 为 base64 表与密文，图 05 为 .rodata 中 %s/%lf %lf/Correct!!/Wrong!/infinity（0xCC70/0xCC73/0xCC7C/0xCC86/0xCC8D）与原文 base64+凯撒+3、32 字符表 0123456789bcdefghjkmnpqrstuvwxyz + 位拆分 + 经纬度二分到 175/25 的说明一致。已修正卡片两处偏移笔误：原文散文写 0x1168、但其代码片段与图 05 字符串表实为 0x1186（Wrong! 相对 0x1170 的 %s 偏移 0x16，Correct!! 在 0x117C），已改为 0x1186。dedup 重跑 recommendation=new，top related 为另一篇 wasm 动态调试卡（0.8869），不重复；无 sources 字段、domain=code-analysis 与 path 首段一致、无比赛名。原文无组件版本，已 --clear 不设 affected_versions。未验证点：未实际运行 wasm2c/IDA 复现。
url: /docs/code-analysis/reverse/code-analysis-reverse-wasm-static-offset-constants-scanf-printf/
draft: false
kb_aliases:
- wasm 静态分析
- wasm 常量偏移
- wasm 0x400 数据段
- wasm2c gcc -c IDA
- wasm 字符串引用偏移
- wasm scanf printf 识别
- wasm 逆向 二分查找
- wasm 逆向 凯撒
---

## 一句话结论

wasm 逆向的静态流程：`wasm2wat` 或 IDA 自带 wasm 模块反汇编出 wat；`wasm2c` 把 wasm 转成 C 后**只编译不链接**（`gcc -c wasm.c -o wasm.o`，配 `wasm-rt.h/wasm-rt-impl.c`）再丢给 IDA 反编译，得到可读的 C 伪代码；由于 wasm 线性内存里字符串/常量集中在数据段末尾且只能被**数值偏移**间接引用（本文数据段从 0x400 起），静态分析的钥匙是「按偏移对表」：函数调用参数里的 0x1170/0x1173/0x1186/0x117C 恰好是格式串偏移 → 认定 scanf/printf；0x4D5/0x4DD 恰好落在 success/failure 串 → 认定分支；数据段开头连续雷同字节 → 直接试 XOR/减常量即可还原（如逐字节 `-66`、base64 解码后凯撒 `+3`、32 字符表位拆分后经纬度二分到 175/25）。

## 原理

- **wasm 是栈式 VM 格式**：局部变量在 `local`、全局在 `global`，`get_local` 入栈 / `set_local` 出栈；没有 x86 那样的直接地址引用，wat 每条指令与字节码一一对应，但可读性差。
- **反汇编工具**：IDA 自带 WebAssembly 处理器模块可直接反汇编 `.wasm`；或用 wabt 的 `wasm2wat wasm.wasm -o wasm.wat` 得到文本格式（S-表达式）。
- **反编译路径**：`wasm2c wasm.wasm -o wasm.c`（wabt）生成 `wasm.c`/`wasm.h`；原始输出与 wat 差别不大、动辄上万行，IDA 也无 wasm 反编译。把 `wasm.c`、`wasm.h` 与 wabt 的 `wasm-rt.h`、`wasm-rt-impl.c`、`wasm-rt-impl.h` 放同一目录，`gcc -c wasm.c -o wasm.o` 只编译不链接（很多 import 函数没有实现，直接链接会报错；我们只要逻辑），再把 `wasm.o` 丢进 IDA 反编译，比直接看 wasm.c 友好很多。
- **数据段与偏移引用**：
  - wasm 的字符串（常量）都放在二进制/线性内存数据段末尾；在 wasm.c 里表现为常量数组定义（如 `data_segment_data_0`），但代码里**不是直接地址引用**，而是 `i32_load(Z_envZ_memory, 0x400 + ...)` 这类数值偏移，直接 xref 找不到。
  - 本文实例的数据段从偏移 `0x400` 开始：`0x400` 起是密文/常量、`0x4D5` 是 success 串、`0x4DD` 是 failure 串；`f24` 从 `0x400` 取字节再 `-66` 返回，就是 flag 的码表；主函数 `_authenticate` 里 `v13 = 0x4D5 / 0x4DD` 的分支暴露了比较结果。
  - 导入函数识别：`f99(0x1170u, ...)`、`f98(0x1173u, ...)`、`f98(0x1186u, ...)`、`f98(0x117Cu, ...)` 的常量参数正好对应字符串常量之间的偏移 → 判断它们是 `scanf`/`printf` 包装。这些偏移是「wasm 里的 import stub 首参 = 格式串指针」的通用特征。
- **常见加密/校验形态（三例）**：
  1. 逐字节减常量：数据段开头三个相同开头字节（flag 前缀三字节）提示 XOR/减偏移，直接减 66 得 flag。
  2. base64 表 + 凯撒：字符串里出现 64 字符 base64 表和密文，解码后 check 循环 `f797(v21, v5 + 3)`、长度 38 → 凯撒 +3，减 3 还原。
  3. 32 字符表 + 位拆分 + 二分查找：`f22` 在 0x400 起的 32 字节表 `0123456789bcdefghjkmnpqrstuvwxyz` 中找输入字符得 0-31；`f23` 用 `(v7 >> (j%5)) & 1` 之类的右移取位并拆成奇偶两路；`f24` 在 `[-180,180]` 与 `[-90,90]` 两个区间里按 bit 做二分（`mid=(lo+hi)/2`），最终要求 `175` 与 `25` → 逆推 bit 流，按表拼接输入。
- **为什么成立**：wasm 的 C 输出（wasm2c）把所有内存访问显式写成 `i32_load(Z_envZ_memory, offset)`，而 `offset` 就是数据段的虚拟偏移，因此「把数值偏移与数据段内容对表」就能恢复原程序里的指针/xref；这是 wasm 静态分析相对普通 ELF 的最大差异点。

## 触发条件

- CTF wasm reverse 题：拿到 `.wasm`（浏览器 F12/Network 下载或从二进制/文件中提取）及加载它的 JS。
- 手头有 wabt（wasm2wat/wasm2c）、gcc、IDA（带 WebAssembly 处理器模块）。
- 程序把输入校验/加密逻辑写在 wasm 里，字符串/表/密文在数据段，通过数值偏移访问。
- 没有符号或符号极少时，需靠字符串/偏移/常量表定位主逻辑。

## 分析步骤

1. 反汇编：`wasm2wat xxx.wasm -o xxx.wat`，或用 IDA 直接打开 `.wasm`。
2. 转 C 并编译成目标文件：
   ```bash
   ./wasm2c wasm.wasm -o wasm.c          # 得到 wasm.c / wasm.h
   # 把 wabt 的 wasm-rt.h / wasm-rt-impl.c / wasm-rt-impl.h 放在同目录
   gcc -c wasm.c -o wasm.o               # 只编译不链接
   ```
3. IDA 打开 `wasm.o` 反编译（或 JEB 加载 wasm），找到 `_authenticate`/`check`/`main` 等入口。
4. 看数据段：wasm 字符串/常量在二进制末尾；记下数据段起始偏移（本文 0x400）与各字符串相对偏移。在 wasm.c 中搜 `data_segment_data` 等数组定义。
5. 按偏移对表：把代码里的数值常量（如 0x4D5、0x4DD、0x1170、0x1173）与数据段内容对齐——命中 success/failure、`%s` 等格式串 → 推出分支与 scanf/printf 语义。
6. 识别算法：数据段开头的表（base64 表 / 32 字符 geohash 表）、循环里的 `+3`、`-66`、`>> (j%5) & 1`、`mid=(lo+hi)/2` 等常量与循环形态。
7. 写逆推脚本（凯撒、减常量、base64 解码、按 bit 二分结果倒推 50 bit 输入）。
8. 用还原出的输入重跑/对照 wasm 原程序验证（或按静态逻辑复算）。

## PoC

```c
// wasm2c 输出的典型形态（省略 do-while 等）
// 还原关键函数：从数据段 0x400 取字节再减 66
v1 = i64_load(Z_envZ_memory, 0x400LL);   // 常量/密文从数据段 0x400 开始
...
v11 = i32_load8_s(Z_envZ_memory, a1 + v13);
return (unsigned __int8)(v11 - 66);      // 逐字节 -66 得 flag
```

```python
# 例 2：base64 解码后凯撒 +3
import base64
data = base64.b64decode("<表内密文>")        # check 循环条件 v14 != 38 -> 长度 38
print(bytes((b - 3) & 0xff for b in data))
# 例 3：32 字符表 + bit 拆分 + 二分到 175 / 25
table = b"0123456789bcdefghjkmnpqrstuvwxyz"
# f23：对每个输入字符 f22 得 0..31 的值 v7，再取 v7 >> (j%5) & 1 得 50 bit
# f24：偶数位/奇数位分别作为宽/高 bit，在 [-180,180] / [-90,90] 二分到 175 / 25
```

## 变体与关联

- **同主题既有卡**：[[code-analysis-reverse-wasm-browser-debug-memory-helpers]]（wasm 静态 wasm2c→IDA + 浏览器 devtools 调试双路径，含 viewChar 内存辅助函数）；本卡侧重「静态 0x400 数据段偏移对表 + 导入函数/结果串识别 + 三个算法实例」。
- **工具变体**：`wasm-decompile`（wasm2c 同仓库的伪 C 反编译）、`wasm2wat` + 手读；JEB 的 wasmbc；IDA WebAssembly 模块直接反汇编。
- **算法识别变体**：wasm 里常见 `i32_load(Z_envZ_memory, 0x400+i)` 形式的表/密文访问；数据段开头的连续常量可作为已知明文前缀猜测 XOR/偏移。
- **其它 wasm 卡**：[[web-generic-wasm-exported-memory-secret-read]]、[[web-generic-wasm-unchecked-index-linear-memory-write]]（wasm 安全/越界方向，与逆向互补）。
- **边界**：wasm 被混淆（自定义 VM、控制流平坦化、常量动态生成）时 wasm2c 输出不可读，需动态调试验证；wasm 的偏移与段布局随编译器和源码变。

## 检测与防御

- **CTF/分析侧**：拿到 wasm 先 `strings` + 数据段 dump；把数值偏移与数据段对齐是最高效的突破口；用 `wasm2c→gcc -c→IDA` 得到可反编译的 C。
- **防御（真实场景）**：wasm 只是客户端代码，不构成保密/安全边界——表、密钥、校验逻辑都可被静态反编译；敏感逻辑与密钥应放服务端，或加签名/完整性校验、strip 符号提高成本。
- **检测**：页面加载的 wasm 与预期 hash 不符、被本地替换/调试；异常来源的 wasm 下载与逆向工具访问。
