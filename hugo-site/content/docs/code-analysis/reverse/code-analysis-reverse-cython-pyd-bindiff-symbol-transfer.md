---
id: code-analysis-reverse-cython-pyd-bindiff-symbol-transfer
title: Cython pyd 无符号逆向的符号恢复：自编译同版本带符号对照模块 + BinDiff 迁移 __Pyx_* 与 __pyx_pf_* 名称
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: cython-pyd-bindiff-symbol-transfer
tags:
- reverse
- python
- cython
- pyd
- bindiff
- symbol-recovery
- ida
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1100
  verified_at: '2026-12-13T01:32:25+08:00'
  notes: 已对照原文与01-05号图核对，自编译带符号pyd后用biniff迁移__Pyx/__pyx_pf名称的流程与原文bindiff用test.pyd恢复符号一致；字符串表与PyInit到__pyx_pymod_exec到__pyx_pw链与图一致；结构知识与TEA识别由既有五张pyd卡覆盖，跳过成立
url: /docs/code-analysis/reverse/code-analysis-reverse-cython-pyd-bindiff-symbol-transfer/
draft: false
kb_aliases:
- Cython pyd BinDiff
- pyd 符号恢复
- 对照模块符号迁移
- /Zi /DEBUG 编译 pyd
- __Pyx 初始化函数定位
---

## 一句话结论

拿到 stripped 的 Cython 编译 `.pyd`（无 pdb/符号）时，先自己用相同 Cython/Python 版本把类似逻辑编译出一个保留符号（MSVC `/Zi` + `/DEBUG`）的对照模块，再用 BinDiff 对目标与对照做函数结构匹配，把 `__Pyx_CreateStringTabAndInitStrings`、`__Pyx_InitCachedBuiltins`、`__Pyx_InitConstants`、`__Pyx_InitCachedConstants`、`__Pyx_InitGlobals`、`__pyx_pymod_exec_*`、`__pyx_pf_*` 等名称迁移到目标，之后按字符串/常量 xref 定位业务逻辑即可大幅降低分析成本。

## 原理

- **Cython 生成物的高度模板化**：同一 Cython 版本生成的扩展在初始化与调用约定上结构一致——字符串表（`__Pyx_CreateStringTabAndInitStrings` 填充 `__pyx_n_s_*`/`__pyx_kp_s_*`）、内置函数缓存（`__Pyx_InitCachedBuiltins` 里 `PyImport_AddModule("builtins")` + `_Pyx_PyObject_GetAttrStrNoError`）、整数/元组常量（`__Pyx_InitConstants` 的 `PyLong_FromLong`、`__Pyx_InitCachedConstants` 的 `PyTuple_Pack`）、全局模块字典 `__pyx_d`、模块入口 `PyInit_<mod>` → `__pyx_pymod_exec_<mod>`，以及每个 Python 函数对应的 `__pyx_pw_`（wrapper）与 `__pyx_pf_`（实现体）。
- **BinDiff 匹配的依据**：BinDiff 用函数的控制流图、调用图、常量/字符串引用等特征计算相似度；模板代码在不同编译单元中几乎逐函数同构，因此即使业务逻辑不同，初始化与运行时支撑函数也能被高置信匹配。
- **符号迁移的收益**：给目标函数重命名后，`pyx_mstate_global` 中的字段语义（哪个槽是 `__pyx_n_s_input`、哪个是 `__pyx_int_256`）可按对照模块的命名直接阅读；再用字符串 xref（`__pyx_n_s_<函数名>` 的两处引用）定位真正的实现体 `__pyx_pf_*`，后续按 PyObject 布局/常量槽/PyNumber 翻译链还原算法。
- **为什么不用签名/字符串硬猜**：业务逻辑中的 Python 调用（`PyNumber_Xor`、`PyObject_GetItem` 等）大量重复，仅凭调用形态无法区分初始化函数与业务函数；符号迁移先把“框架层”命名锚定，剩余的未知函数才是业务逻辑。
- **边界**：对照模块必须用相同 Cython 版本、相近优化等级与目标架构（32/64 位）编译，否则结构差异会降低匹配率；BinDiff 的匹配结果仍需人工按 xref/调用关系复核。

## 触发条件

- 目标为 Cython 编译的 `.pyd`/`.so` 扩展且被剥离符号（无 pdb、函数名被去除）；
- 能确定目标的大致构建环境（Cython 版本、Python 版本、MSVC/Mingw、位数）；
- 能在本地用同版本工具链编译一个结构类似的对照模块（不一定与原源码相同）；
- 具备 BinDiff（或 IDA 的 BinDiff 插件）与反编译环境。

## 利用步骤

1. 编写一个最小的 Cython 扩展（包含输入、循环、函数调用等典型结构），在 `setup.py` 中加 `/Zi` 与 `/DEBUG`（Linux 下 `-g`）保留符号，编译出对照 `.pyd`；记录其 `__Pyx_*`/`__pyx_pf_*` 名称与 `pyx_mstate_global` 布局。
2. 在 IDA 中分别加载目标 pyd 与对照 pyd，运行 BinDiff，查看匹配列表；优先确认初始化类函数（字符串表、builtins、常量、模块执行）的高相似匹配。
3. 按匹配结果把名称应用到目标 pyd；用对照模块的字段偏移理解 `__pyx_mstate_global` 中 `__pyx_n_s_*`/`__pyx_int_*` 槽。
4. 对业务字符串（如提示语、比较常量、模块/函数名）取 xref，按既有“两处引用第二处为实现体”的规则定位 `__pyx_pf_*`。
5. 进入实现体后按 PyObject 布局、常量槽回溯、PyNumber 调用序列翻译与差分验证还原算法（见关联链路卡）。

## PoC

对照模块的最小编译配置（Windows，保留符号）：

```python
# setup.py
from setuptools import setup, Extension
from Cython.Build import cythonize

ext = [Extension(
    name="reference",
    sources=["reference.py"],
    extra_compile_args=["/Zi"],
    extra_link_args=["/DEBUG"],
)]
setup(name="reference", ext_modules=cythonize(ext, annotate=True))
# python setup.py build_ext --inplace
```

随后将生成的 `reference.pyd` 与目标 pyd 一起丢进 BinDiff，按函数匹配迁移符号。原文即用这种方式为无符号 pyd 恢复名称后继续静态分析；PoC 未在本机复跑。

## 变体与关联

- **无对照编译条件**：可改用同版本 Cython 自带检测/模板函数特征（`__Pyx_CreateStringTabAndInitStrings` 的字符串表写入模式）做 pattern 匹配，但准确率低于 BinDiff。
- **符号迁移后的分析**：见 [[code-analysis-reverse-cython-pyd-check-function-recovery-chain]]（五段还原链）、[[code-analysis-reverse-cython-pyd-wrapper-vs-impl-xref]]（两处 xref 定位实现体）、[[code-analysis-reverse-cython-pyd-constant-slot-xref]]、[[code-analysis-reverse-cython-pyd-pyobject-layout-dq]]、[[code-analysis-reverse-cython-pyd-py-number-api-translation]]。
- **算法识别**：还原出的运算序列若出现 `sum += delta`、移位/异或混合、`key[sum & 3]` 等特征，可按 [[code-analysis-reverse-crypto-encoding-identification-decrypt]] 的 TEA/XTEA 特征识别并编写逆运算。
- **其他 BinDiff 应用**：固件/Windows DLL 的符号迁移见 code-analysis/reverse/firmware 与 windows 下相关卡；本卡是其在 Cython pyd 模板代码上的应用。

## 检测与防御

- **保护侧**：剥离符号只是提高门槛；结合 Cython 优化（`CYTHON_LIMITED_API`、关闭 docstring、去除 `annotate`）、控制流平坦化与常量加密，能进一步降低 BinDiff 匹配与逻辑还原效果。
- **分析侧实践**：先做函数聚类/相似度排序，优先命名高频模板函数；对 BinDiff 低置信匹配保持怀疑，用字符串与调用图佐证。
- **注意**：符号迁移只恢复“名称”，业务逻辑仍需按数据流与常量/API 语义逐段翻译和差分验证，避免把模板函数误判为业务函数。
