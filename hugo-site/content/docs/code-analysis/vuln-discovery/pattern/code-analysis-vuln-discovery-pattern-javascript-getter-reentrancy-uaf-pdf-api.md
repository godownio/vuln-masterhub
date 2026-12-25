---
id: code-analysis-vuln-discovery-pattern-javascript-getter-reentrancy-uaf-pdf-api
title: PDF 阅读器 JS getter 重入 UAF 模式：Object.defineProperty getter 里 closeDoc() 释放文档对象，createIcon/addField 后续遍历或赋值已释放对象
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery/pattern
technique: javascript-getter-reentrancy-document-free-uaf
tags:
- uaf
- javascript
- getter
- reentrancy
- pdf-reader
- foxit
- vulnerability-pattern
- client-side
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1359
  verified_at: '2026-12-17T12:27:43+08:00'
  notes: 已对照原文与15张图片核对：图01 的数组下标 getter 调 app.activeDocs[0].closeDoc() 后 createIcon(arg1,22,1) 触发 UAF（ZDI-18-1157）、图02 WinDbg 崩溃点 mov eax,[ecx]/call [eax+8] 且 ecx 在 free-ed allocation、图14 最小化 PoC（free 数组 getter + addField + foo.display=free，ZDI-18-1198）、图15 WinDbg +0x11d20d mov eax,[ebx]/call [eax+168h] 且 ebx 在 free-ed allocation，均与卡内 PoC/崩溃分析一致；原文未给完整 RCE 利用与修复版本，卡内已注明；未在本库复跑。
url: /docs/code-analysis/vuln-discovery/pattern/code-analysis-vuln-discovery-pattern-javascript-getter-reentrancy-uaf-pdf-api/
draft: false
kb_aliases:
- getter 重入 UAF
- closeDoc UAF
- createIcon UAF
- addField display UAF
- Foxit Reader JS UAF
- ZDI-18-1157
- ZDI-18-1198
- app.activeDocs closeDoc
- PDF JS getter 释放
---

## 一句话结论

PDF 阅读器（Foxit Reader）的 JS API 会在参数对象上触发攻击者定义的 getter：在 `Object.defineProperty(arg, "0", {get: function(){ app.activeDocs[0].closeDoc(); ... }})` 的 getter 回调里调用 `closeDoc()` 释放当前 Doc 对象，随后 API 继续遍历该数组/读取该属性时就在已释放对象上操作——`createIcon(arg1,22,1)`（ZDI-18-1157）与 `foo.display = free`（ZDI-18-1198）都落在这个模式上，崩溃点为 `mov eax,[reg]` 读悬垂指针后 `call [eax+offset]` 的间接调用。

## 原理

- PDF 内嵌 JS 可调用阅读器宿主 API（`app.activeDocs[0]`、`createIcon`、`addField`、`Field` 属性等）。JS 的 `Object.defineProperty` 可给数组/对象定义访问器属性，宿主内部在读取元素或做类型转换时会同步调用用户 getter——形成对宿主的「重入」。
- **createIcon 路径（ZDI-18-1157）**：`arg1 = [1]` 且 `arg1[0]` 定义为 getter；`app.activeDocs[0].createIcon(arg1, 22, 1)` 在遍历 `arg1` 时触发 getter；getter 里 `app.activeDocs[0].closeDoc()` 强制释放 Doc 对象；遍历继续时访问的是已释放对象内存 → UAF。
- **addField 属性赋值路径（ZDI-18-1198）**：先 `addField(...)` 拿 `Field` 对象，再把带 getter 的 `free` 数组赋给 `foo.display`（或 `foo.comb` 等属性）；属性 setter 在读取/转换 `free` 时触发 getter → `closeDoc()` 释放文档 → 后续使用悬垂对象 → UAF。
- **崩溃特征**（WinDbg）：`FoxitReader!CryptUIWizExport+0x56f75`（createIcon 例）`mov eax,dword ptr [ecx]`（UAF 读）→ `call dword ptr [eax+8]`（间接调用/潜在 RCE）；`+0x11d20d`（addField 例）`mov eax,dword ptr [ebx]` → `call dword ptr [eax+168h]`；`!heap -p -a <reg>` 显示指针在 free-ed allocation。
- **为什么危险**：间接调用的目标取自被释放堆对象的内容（EAX = 悬垂对象里的字段），若攻击者在 free 后重新占用该堆块并控制该字段，即可控 EIP → RCE（原文只到崩溃/控件指示，未给完整利用）。
- 同模式在 Foxit 上由语法模糊测试批量找到多个（ZDI-18-1198 以及 ZDI-18-1183、ZDI-18-1162、ZDI-18-1208 等同类）。

## 触发条件

- 目标为带 JS 引擎的 PDF 阅读器（原文 Foxit Reader），打开含恶意 JS 的 PDF（无用户交互以外的条件）。
- 宿主 API 在参数处理/属性赋值时同步调用用户 getter（对象属性访问器），且不防重入。
- getter 回调可调用会释放当前对象（文档/页面）的宿主方法（如 `closeDoc()`）而不禁止后续使用。
- 受影响版本未修复（具体修复版本原文未给）。

## 利用步骤

1. 在 PDF 内嵌 JS，构造数组并给下标 `"0"` 定义 getter，getter 里调用 `app.activeDocs[0].closeDoc()`。
2. 调用目标 API 使其在后续流程中读取该数组/属性：`app.activeDocs[0].createIcon(arg1,22,1)`，或 `addField(...)` 后用 `try { foo.display = free; } catch(e){}`。
3. API 参数处理触发 getter → 文档对象被释放 → 继续访问悬垂对象 → 崩溃（UAF）。
4. WinDbg 确认崩溃指令（`mov eax,[reg]` / `call [eax+off]`）与 `!heap -p -a` 的 free-ed 分配；最小化 PoC。
5. 若要进一步利用：在 getter 内 closeDoc 之后重新分配/占位被释放的堆块，控制间接调用目标的字段（原文未演示完整链）。

## PoC

ZDI-18-1157 概念（原文）：

```javascript
var arg1 = [1];

Object.defineProperty(arg1, "0", {
    get: function () {
        // freeing the doc object
        app.activeDocs[0].closeDoc();
        return "Icon";
    }
});

// causes the access violation
app.activeDocs[0].createIcon(arg1, 22, 1);
```

ZDI-18-1198 最小化 PoC（原文图 14）：

```javascript
var free = [1];

Object.defineProperty(free, "0", {get: function () { app.activeDocs[0].closeDoc(); return 9;}});

var foo = this.addField("H1f3peel1y", "checkbox", 1, [8,4,9,3]);

try { foo.display = free; } catch(e) {}
```

崩溃分析节选（原文 WinDbg 截图）：

```text
FoxitReader!CryptUIWizExport+0x56f75:
017b42f5 8b01    mov     eax,dword ptr [ecx]      <-- UAF here
017b42f7 ff5008  call    dword ptr [eax+8]        <-- RCE here
(14ec.af4): Access violation - code c0000005
0:000> !heap -p -a ecx → in free-ed allocation
```

说明：原文只到崩溃与控件指示（注释 RCE here），未给出完整 RCE 利用；未在本库环境复跑。

## 变体与关联

- 把该模式泛化成 Dharma 语法模糊器模板找同类：[[code-analysis-dynamic-fuzzing-dharma-grammar-pdf-js-api-foxit]]。
- 其它 JS 引擎/浏览器 UAF 思路见 binary/pwn/browser 目录；《JS 回调/重入导致宿主对象被释放》的通用模式可类推到其它宿主 API（插件、ActiveX、文档对象模型）。
- 变体：getter 不只限于 `closeDoc()`——任何能间接释放当前对象/页面的宿主回调都可尝试；getter 可用在数组元素、`valueOf`/`toString`、`Symbol.toPrimitive` 等会被强制转换处。
- 边界：修复后宿主会对参数对象做快照或禁止重入；无 JS 支持或未开放上述 API 的阅读器无此面。

## 检测与防御

- 检测：PDF JS 出现 `Object.defineProperty` + `get` + `app.activeDocs`/`closeDoc` 组合；崩溃于 `mov eax,[reg]` 后紧随 `call [eax+off]` 且 `!heap` 显示 free-ed。
- 防御：更新阅读器（Foxit 已修复相关 ZDI 编号）；禁止在 API 参数处理/属性赋值的回调中重入宿主（快照参数、校验对象存活、延迟释放）；关闭/限制 PDF JS 执行、启用阅读器沙箱与只读保护。
