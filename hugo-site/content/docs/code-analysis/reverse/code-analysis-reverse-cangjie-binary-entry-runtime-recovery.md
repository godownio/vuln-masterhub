---
id: code-analysis-reverse-cangjie-binary-entry-runtime-recovery
title: 仓颉(Cangjie)编译二进制入口链定位：CRT→CJ_MRT_CjRuntimeStart→cj_entry_→user_main 追踪与 BinDiff 去符号恢复
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: cangjie-runtime-entry-chain-symbol-recovery
tags:
- cangjie
- reverse
- windows
- ida
- bindiff
- symbol-recovery
- runtime
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1127
  verified_at: '2026-12-13T07:07:52+08:00'
  notes: 已对照原文全文核对，入口链CRT至user_main及_initenv锚点与原文一致，无比赛名与泄漏字段
url: /docs/code-analysis/reverse/code-analysis-reverse-cangjie-binary-entry-runtime-recovery/
draft: false
kb_aliases:
- 仓颉入口定位
- cj_entry_ 定位
- CJ_MRT_CjRuntimeStart
- 仓颉去符号逆向
- 仓颉 BinDiff 符号移植
- Cangjie 二进制识别
---

## 一句话结论

仓颉（Cangjie）编译的 Windows 原生程序仍然沿用 CRT 入口链（`mainCRTStartup`/`WinMainCRTStartup` → `_tmainCRTStartup` → `main`），但 `main` 只是运行时引导：依次调用 `CJ_MRT_CjRuntimeInit()`、`CJ_MRT_SetCommandLineArgs(argc, argv)`，最后 `CJ_MRT_CjRuntimeStart(cj_entry_)` 进入仓颉运行时，再由 `cj_entry_` 里的 `default_global_init_()` 与 `user_main()` 到达用户 `main`；符号被去除时可用 `main` 中 `_initenv` 赋值后紧邻的运行时启动调用作特征定位，并用同版本 cjc 的带符号参考构建做 BinDiff 符号移植，把 `sub_*` 批量还原成语义函数。

## 原理

- **入口链固定**：cjc 输出原生 PE，入口仍是 CRT 的 `mainCRTStartup`/`WinMainCRTStartup`，二者共同进入 `_tmainCRTStartup`，其中执行 `result = main(argc, argv, envp)`。
- **运行时接管**：仓颉的 `main` 先调用 `CJ_MRT_CjRuntimeInit()` 初始化运行时、`CJ_MRT_SetCommandLineArgs()` 保存参数，然后 `return CJ_MRT_CjRuntimeStart(cj_entry_)`；`cj_entry_` 先调 `default_global_init_()` 完成全局初始化，再调 `user_main()`（用户 main 的包装函数，内部可见 `std.core::println` 等标准库调用），退出时经 `std.core::CJ_CORE_ExecAtexitCallbacks`。
- **函数体指纹**：仓颉函数开头普遍带固定序言——栈与 `*(v0+40)` 比较后调 `CJ_MCC_StackGrowStub()`、`*(v0+48)` 非零调 `CJ_MCC_Safepoint()`、并调 `CJ_MCC_CheckThreadLocalDataOffset()`。`CJ_MCC_*` 序言是判断"某函数是否为仓颉函数"的强特征，也可用于在去符号二进制中识别函数群。
- **去符号定位**：符号被 strip 后，`main` 中 `_initenv = qword_...` 赋值后紧跟的 `result = fun3(argc, argv)` 就是 `CJ_MRT_CjRuntimeStart` 的调用点（原文的 `fun3` 即此函数）；跟入后 `default_global_init_` 调用之后的下一个调用即 `user_main`。
- **BinDiff 符号恢复**：用同版本 cjc 编译一个结构相近、保留符号的参考程序，与目标去符号二进制做 BinDiff 类工具的函数匹配并回填函数名；对 C++/Rust 等去符号程序同理，匹配质量取决于编译器版本与编译选项是否一致。
- **为什么可行**：仓颉公测期编译产物符号保留较全（`CJ_MRT_*`、`CJ_MCC_*`、`std.core::*` 前缀），且运行时引导代码结构稳定、重复度高，跨样本迁移识别成本低。

## 触发条件

- 目标是仓颉语言（cjc）编译的原生二进制（原文样本为 Windows PE，IDA 9.0 可识别）。
- 符号保留时可直接按 `CJ_MRT_*`/`CJ_MCC_*`/`std.core::` 前缀搜索；去符号时需能获得同版本编译器的参考构建，且目标未做内联/控制流平坦化等打散运行时链的混淆。
- 需要定位用户逻辑（main 所在）而非仅做语言识别。

## 利用步骤

1. IDA 打开样本；若符号在，直接搜 `CJ_MRT_CjRuntimeStart`，其参数即 `cj_entry_`，跟入。
2. 若无符号，从 CRT 入口（`mainCRTStartup`/`WinMainCRTStartup`）跟到 `_tmainCRTStartup`，再跟到调用 `main(argc, argv, envp)` 处。
3. 在 `main` 中识别三连调用：`CJ_MRT_CjRuntimeInit`、`CJ_MRT_SetCommandLineArgs`、`CJ_MRT_CjRuntimeStart`；去符号时以 `_initenv` 赋值后紧邻的 `funX(argc, argv)` 调用为锚点。
4. 进入 `cj_entry_`：先 `default_global_init_()`，随后的调用即 `user_main`，其内是用户 main 的包装（可见 `std.core::println` 等）。
5. 用同版本 cjc 编译带符号的参考程序，BinDiff 与目标匹配后批量回填函数名，再按语义分析业务逻辑。
6. 注意字符串直接搜索可能失败——仓颉可启用自带字符串混淆，需先还原字符串（见字符串混淆卡）或从调用点参数定位。

## PoC

无 PoC（纯静态分析流程，原文以 IDA 9.0 演示）。识别用伪代码特征：

```text
main:
  sub_140035ED0(argc, argv, envp)          // CRT 环境准备
  CJ_MRT_CjRuntimeInit()
  CJ_MRT_SetCommandLineArgs(argc, argv)
  return CJ_MRT_CjRuntimeStart(cj_entry_)

cj_entry_:
  ... CJ_MCC_StackGrowStub() / CJ_MCC_Safepoint() ...
  CJ_MCC_CheckThreadLocalDataOffset()
  default_global_init_()
  v6 = user_main()
  std.core::CJ_CORE_ExecAtexitCallbacks(v7)
```

去符号样本中 `main` 的锚点伪代码：

```text
_initenv = qword_1401B0018;
result = fun3(dword_1401B0028, qword_1401B0020);   // fun3 == CJ_MRT_CjRuntimeStart
```

## 变体与关联

- 关联 [[code-analysis-reverse-cython-pyd-bindiff-symbol-transfer]]：BinDiff 符号移植用于 Cython `.pyd`；本卡把同一思路用于仓颉原生二进制，语言不同、锚点不同。
- 关联 [[ctf-reverse-cangjie-segment-transform-btree-print-order]]：该卡利用带符号仓颉二进制中的 `std.core::StringBuilder::append` 定位用户校验逻辑；本卡补充入口链追踪与去符号场景，二者互补。
- 变体：动态调试——在 `CJ_MRT_CjRuntimeStart` 或 `user_main` 下断点可跳过启动直达用户逻辑；仓颉程序运行需运行库（`libcangjie-runtime`、`libsecurec`），样本未附带时从官方编译库取同版本。
- 边界：仓颉版本更新可能改变运行时符号名与函数序言形态（`CJ_MCC_*`）；BinDiff 对编译器版本/编译选项/优化级别敏感，参考构建不一致时匹配率下降。

## 检测与防御

- 对分析方：`CJ_MCC_*` 函数序言、`CJ_MRT_*` 启动三连、`std.core::` 前缀符号可作为仓颉编译产物的批量语言指纹，用于样本归类与供应链溯源。
- 对开发者：发布前 strip 符号并对函数名/变量名混淆（仓颉支持一键混淆）与控制流平坦化，可显著提高按本流程定位入口与用户逻辑的成本。
- 注意：公测期带符号发布是常见配置，语言指纹非常明显；不要把"换一门新语言"当作保护手段。
