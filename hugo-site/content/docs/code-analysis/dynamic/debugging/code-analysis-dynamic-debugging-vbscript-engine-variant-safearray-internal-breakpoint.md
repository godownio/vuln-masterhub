---
id: code-analysis-dynamic-debugging-vbscript-engine-variant-safearray-internal-breakpoint
title: VBScript 引擎调试定位：VARIANT/SAFEARRAY 内存布局 + IsEmpty/IsObject/VarType/LenB 内建函数代理断点观察任意脚本变量
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: vbscript-engine-variant-safearray-breakpoint
tags:
- reverse-engineering
- windows
- debugging
- vbscript
- ie
- variant
- safearray
- bstr
- breakpoint
- browser-exploit-analysis
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-18'
verification:
  verified_by: verifier-V935
  verified_at: '2026-11-18T00:04:43+08:00'
  notes: 已对照原文与全部29张图核对：AssignVar 签名与 VariantCopyInd、0x400C=VT_VARIANT|VT_BYREF 及 pvarVal 解引用、隐式声明全零、MakeArray cDims 0返回/>64 RaiseErrorHr(0x800A0009)、SafeArrayCreate(0xC)、16字节元素、a2+16*cDims-16 递减读维、RedimPreserveArray 维数比对+SafeArrayRedim、VbsVarType 签名/arg_8/mov [ecx+8],ax/0x800A01C2、PvarGetVarVal 0x4A/0x0C→0x9→ObjGetDefault 均与原文一致。修正两处：1) LenB("Hello") 不应为0x20（应为0x0A），原文截图0x20来自 LenB(a) 的 16 字符 Double 转字符串；2) PoC 中 Dim arr(3) 后 ReDim Preserve 非法，改为 Dim arr()+ReDim arr(3)。dedup 与 CVE-2014-6332 利用链卡、DispCallFunc 调试卡均非同链。分析环境为研究环境非受影响版本。未复跑调试环境。
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-vbscript-engine-variant-safearray-internal-breakpoint/
draft: false
kb_aliases:
- vbscript.dll 调试
- VBScript 变量断点
- VbsVarType 断点
- VbsLenB 断点
- VARIANT 内存布局
- SAFEARRAY 结构
- MakeArray 逆向
- RedimPreserveArray 分析
- VT_VARIANT VT_BYREF 0x400C
- BSTR 长度前缀
---

## 一句话结论

分析 IE/VBScript 引擎漏洞时，如果无法直接对脚本变量下断，可以在 `vbscript!VbsIsEmpty`、`vbscript!VbsIsObject`、`vbscript!VbsVarType`、`vbscript!VbsLenB` 等内建函数下断点——脚本显式调用它们即命中，从栈上参数取到变量的 `VARIANT*`；再结合 VARIANT/SAFEARRAY 的内存布局和 `AssignVar`、`MakeArray`、`RedimPreserveArray`、`SafeArrayCreate`、`SafeArrayRedim` 等关键函数，就能在任意位置读取脚本变量的值、内存地址、数组元素区以及数组重定义行为。

## 原理

- **Variant 是 VBScript 唯一数据类型**：变量实体为 16 字节 `VARIANT`，偏移 0 的 `vt`（`VARTYPE`，取低 16 位）标明类型。特殊组合 `0x400C = VT_VARIANT(0x0C) | VT_BYREF(0x4000)` 表示"指向 VARIANT 的引用"，此时真实数据应通过 `pvarVal` 字段再解引用一层；分析值时必须先判 `vt` 是否为 `0x400C`/`0x4000` 位，否则会把指针当值读。
- **赋值路径**：脚本赋值进入 `vbscript!AssignVar(lpAddend, pvarg, pvargSrc, ...)`，内部按源 `vt` 分支，默认走 `VariantCopyInd(&pvarDest, pvargSrc)` 深拷贝；隐式声明变量的 `pvarg` 内容全零（vt=VT_EMPTY）。断在此函数可捕获每次赋值的目标地址与源值。
- **内建函数是可控断点**：`IsEmpty`、`IsObject`、`VarType`、`LenB` 分别由 `vbscript!VbsIsEmpty`、`vbscript!VbsIsObject`、`vbscript!VbsVarType`、`vbscript!VbsLenB` 实现，参数以 `VARIANT*` 传入（如 `VbsVarType` 的第三个参数/`arg_8`）。脚本主动调用即可在指定语句处"停住"，把断点精确放到想观察的变量上。
- **VarType 实现链**：`VbsVarType` 调 `GetVarType`；后者调 `PvarGetVarVal`，若 `vt` 为 `0x4A` 或 `0x0C` 先解引用 `pvarVal`，再与 `VT_DISPATCH(0x9)` 比较，非对象直接返回 `vt`，对象则走 `ObjGetDefault` 取默认值类型；`VbsVarType` 最后把类型值写回结果变量（`mov [ecx+8], ax`）。类型不匹配错误分支返回 `0x800A01C2`。
- **LenB 与 BSTR 布局**：`VbsLenB` 经 `VAR::BstrGetVal`：参数 vt 不是 `VT_BSTR(8)` 时先 `VAR::PvarConvert` 转成 BSTR；随后取 BSTR 长度（`cbLengthBstr` 读取 `[BSTR指针-4]` 的 4 字节长度字段），即 UTF-16 字节数（字符数×2）。故 `LenB("Hello")` 应为 `0x0A`（10 字节）；原文截图中的 `0x20` 对应的是 `LenB(a)`，a=1.12345678901235 经 PvarConvert 转成的 16 字符字符串（16×2=32=0x20）。
- **数组由 SAFEARRAY 描述**：`SAFEARRAY` 结构为 `{cDims, fFeatures, cbElements, cLocks, pvData, rgsabound[]}`，`rgsabound[i] = {cElements, lLbound}`。`vbscript!MakeArray(cDims, VAR*)` 先校验 `cDims` 取值 1~64（0 直接返回，>64 抛 `RaiseErrorHr(0x800A0009,...)` 下标越界），再对每维置 `lLbound=0`、`cElements=维大小+1`（`Dim a(3)` 即 4 个元素），最后 `SafeArrayCreate(0xC /* VT_VARIANT */, cDims, rgsabound)`；元素为 16 字节 VARIANT，元素赋值把元素所在内存偏移直接传给 `AssignVar`。
- **多维数组参数布局**：各维大小在 `MakeArray` 第二参数的 VAR 内存里从最高维到最低维排列，代码用 `var + 16*cDims - 16` 定位最低维后逐次 `-16` 读取，分析栈内存时据此还原维度顺序。
- **ReDim/Preserve**：`vbscript!RedimPreserveArray` 先把新 `cElements/lLbound` 填入 `psaboundNew`，再逐维比对旧 `SAFEARRAY` 的 `cDims` 与新维数，不一致抛 `0x800A0009`（如对一维数组执行 `ReDim Preserve a(5,2)`），一致才调 `SafeArrayRedim(oldSA, &psaboundNew)`。

## 触发条件

- 原文验证环境：Windows 7 SP1 + IE `8.0.7601.17514` + `vbscript.dll 5.8.7601.17514`；方法针对 `vbscript.dll` 的导出函数与数据结构，同源版本通用。
- 调试器可 attach 或调试启动 `iexplore.exe`，并能访问 `vbscript` 模块符号/导出（无符号可按导出名或特征定位）。
- 页面包含可执行的 VBScript，且能执行到目标变量所在语句（自备最小 PoC 页面即可）。

## 利用步骤

1. 编写 `<script LANGUAGE="VBScript">` 页面，在目标变量读写位置后显式调用 `IsEmpty(x)`/`IsObject(x)`/`VarType(x)`/`LenB(x)` 作为停靠点。
2. 调试器在 `vbscript!VbsVarType`、`vbscript!VbsIsEmpty`、`vbscript!VbsIsObject`、`vbscript!VbsLenB` 下断，打开/刷新页面。
3. 命中后从栈参数（如 `[ebp+arg_8]` / 第三参数）读出 `VARIANT*`，即目标变量的真实地址；对 `0x400C` 继续取 `pvarVal`。
4. 按 `vt` 解释内容：整数看 `lVal`、浮点看 `dblVal`、字符串为 `bstrVal`（其指针前 4 字节为字节长度）。
5. 分析数组：断 `vbscript!MakeArray` 读 `cDims` 与栈上维度列表，`SafeArrayCreate` 返回后取 `SAFEARRAY.pvData` 为元素区；元素赋值处断 `AssignVar`（第一参数指向元素内存）。
6. 分析重定义：断 `vbscript!RedimPreserveArray`，比较 `psaboundNew` 与旧 `SAFEARRAY.cDims`，再单步进 `SafeArrayRedim` 观察新旧 `cElements` 与返回 HRESULT。

## PoC

```html
<!doctype html>
<html><body>
<script LANGUAGE="VBScript">
  Dim a
  a = &h1234
  IsEmpty(a)      ' 断 vbscript!VbsIsEmpty，arg_8 -> a 的 VARIANT
  IsObject(a)     ' 断 vbscript!VbsIsObject
  VarType(a)      ' 断 vbscript!VbsVarType，此时 vt=0x0002(VT_I2)，值 0x1234
  LenB("Hello")   ' 断 vbscript!VbsLenB，BSTR 长度字段=0x0A（10 字节）；原文截图中 0x20 来自 LenB(a)（a=1.12345678901235，转成 16 字符 → 32 字节）
  Dim arr()             ' ReDim 只能作用于动态数组（Dim arr() 形式）
  ReDim arr(3)          ' MakeArray(cDims=1, n=3) -> rgsabound.cElements=4
  arr(0) = "Alan"       ' 元素赋值经 AssignVar
  ReDim Preserve arr(5)  ' 断 RedimPreserveArray -> SafeArrayRedim
</script>
</body></html>
```

调试观察要点（原文实测）：`VbsVarType` 命中时 `eax=0x1234`、`vt=2`；`LenB(a)`（a=1.12345678901235 经 `VAR::PvarConvert` 转成 16 字符 BSTR）经 `CbBstr` 返回 `0x20`；`cbLengthBstr` 读取 `[BSTR指针-4]` 的 4 字节长度字段（若字符串为 `Hello` 则为 `0x0A`）。本卡未复跑环境。

## 变体与关联

- **代理断点可扩展**：`IsArray`、`TypeName`、`Len`、`CStr` 等内建函数同样以 VARIANT 为参数，可作为不同类型变量的停靠点；对象变量可先 `IsObject` 再断 `ObjGetDefault` 解引用 `IDispatch`。
- **关联 CVE-2014-6332**：该漏洞本质是 `SafeArrayRedim` 对 `cElements` 边界校验缺失，`0x80000000` 分配失败后数组越界；用本方法观察 `RedimPreserveArray`/`SafeArrayRedim` 的参数与返回值，是理解该链的前置调试手段（已有专门利用卡）。
- **同类方法**：与"在 `OLEAUT32!DispCallFunc` 下断定位 ActiveX 控件方法"同属"在统一内部入口下断、把脚本层行为映射到引擎函数"的调试思路。

## 检测与防御

- 本卡是分析方法，不直接构成攻击面；对攻击面防御而言，重点是 vbscript.dll 的补丁管理与在 IE 中禁用 VBScript 引擎。
- 对分析/取证：脚本引擎调试可辅助判定漏洞成因与影响面；生产环境可通过禁用 VBScript、限制旧版 IE 使用来减少 VBScript 引擎漏洞暴露。
