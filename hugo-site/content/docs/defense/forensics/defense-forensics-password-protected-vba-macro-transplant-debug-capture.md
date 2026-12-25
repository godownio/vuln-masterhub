---
id: defense-forensics-password-protected-vba-macro-transplant-debug-capture
title: 密码保护的恶意宏动态分析：oledump 提取 VBA 流，移植 AutoOpen 到新文档、删自删除行并断点捕获释放的 exe
type: scenario
domain: defense
path: defense/forensics
technique: password-protected-vba-macro-transplant-breakpoint-capture-dropped-binary
tags:
- forensics
- malware
- office
- docm
- vba
- ole
- oledump
- certutil
- dynamic-analysis
- debugging
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1181
  verified_at: '2026-12-13T18:48:31+08:00'
  notes: 已对照原文全文与12张图核对：oledump流列表A3 M VBA/ThisDocument、工程密码仅锁编辑、AutoOpen中Asc(..)Xor 7、隐藏temp1写入xpkdb、双层certutil -decode temp1 temp|certutil -decode temp temp.exe、del temp.exe自删除与断点捕获释放exe均与图一致；已按反编译图修正校验逻辑为输入左移6位存入v9[j+64]后与常量前54项比较，并将别名密码绕过改为密码保护下分析；无比赛名、无source字段
url: /docs/defense/forensics/defense-forensics-password-protected-vba-macro-transplant-debug-capture/
draft: false
kb_aliases:
- docm 恶意宏分析
- oledump 提取 VBA
- 宏工程密码保护下的动态分析
- 移植宏到新文档调试
- certutil 双层解码释放 exe
- 恶意宏释放样本捕获
---

## 一句话结论

遇到 VBA 工程带密码、无法直接编辑的 `.docm` 恶意宏时，先用 `oledump.py` 列出 OLE 流并导出带 `M` 标记的 `VBA/ThisDocument` 源码，静态看懂 `AutoOpen`；再把该宏源码复制进一个新建文档的模块、删掉批处理里的 `del temp.exe` 自删除行并下断点运行，即可在文档模板目录捕获宏通过 `certutil -decode` 释放的 `temp.exe`，之后按源码里的校验逻辑（如左移 6 位后比对常量）逆出参数。

## 原理

- **OLE 复合文档与宏存储**：`.doc` 是 OLE 复合文档；`.docm` 本质是 OOXML zip 包（`word/vbaProject.bin`）且允许嵌入 VBA，`.docx` 不允许宏。宏代码以 VBA 数据流形式存放在 OLE 结构中。
- **oledump 的流标记**：`oledump.py sample.docm` 列出各数据流；流名前的**大写 `M`** 表示未压缩的 VBA 源码流（如 `VBA/ThisDocument`），**小写 `m`** 表示压缩流，oledump 提取时会自动解压。`-s A3 -v` 可直接导出指定流的源码。
- **工程密码只锁编辑**：VBA 工程设置 Project 密码后，Office 的“查看宏/编辑”会弹密码框，无法在原文档里修改宏；但文档打开时 `AutoOpen` 仍照常执行——密码保护的是开发环境入口，不是运行。
- **AutoOpen 的投放链**（本例）：打开文档 → `MsgBox`/`InputBox` 取得输入 → 每个字符 `Asc(...) Xor 7` 得到 `Result` → `Scripting.FileSystemObject.CreateTextFile` 把大段 `xpkdb` 文本写进隐藏的 `temp1` → 写 `temp.bat`：`certutil -decode temp1 temp|certutil -decode temp temp.exe`（双层 Base64 解码出 PE）→ `WScript.Shell.Exec` 运行 `temp.exe "<Result>"` 并读取标准输出 → 批处理最后 `del temp.exe` 自删除。
- **移植宏捕获样本**：把 `AutoOpen` 全部源码复制到任意新文档的 VBA 模块（新文档工程无密码，可编辑），删除 `batFile.WriteLine "del temp.exe"`（或注释），在 `objExec = objShell.Exec(...)` 附近下断点后运行；宏执行完 `temp.exe` 不再被删，可在 `ThisDocument.Path`（新文档位于 `%APPDATA%\Microsoft\Templates`）找到释放的二进制。
- **为什么可行**：宏代码只依赖 `ThisDocument.Path` 与 `WScript.Shell`/`FileSystemObject`，与原始文档内容无关；换宿主文档不改变行为，断点让分析者在自删除前接管。
- **后续逆推**：示例 exe 的校验函数把输入第 j 个字符左移 6 位存入 `v9[j+64]`（j<54），再与常量数组前 54 项 `v9[0..53]` 逐项比较；因此 `flag[i] = chr((v9[i] >> 6) ^ 7)`。

## 触发条件

- 样本为允许宏的 Office 文档（`.docm`/`.doc` 等），且 `AutoOpen`/`Document_Open` 等自动执行入口存在。
- 分析环境允许运行 Office 宏（未启用“禁用所有宏”策略；建议在隔离虚拟机/快照中操作）。
- 原宏工程设置了密码，无法直接编辑；但 VBA 编辑器在新文档中可正常使用。
- 投放链依赖 `certutil.exe`、`WScript.Shell`、`Scripting.FileSystemObject` 等 Windows 自带组件（若被禁用需另行处理）。

## 利用步骤

1. 静态提取：`python oledump.py sample.docm` 找到带 `M` 的流（如 `A3: M ... 'VBA/ThisDocument'`），`python oledump.py -s A3 -v sample.docm > macro.vba`，用编辑器读 `AutoOpen`。
2. 识别投放链：记录写入的临时文件、批处理命令行（`certutil -decode` 次数）、自删除语句、程序参数（`Result`）与输入变换（如 `Xor 7`）。
3. 新建一个空白 Word 文档，打开 VBA 编辑器新建模块，粘贴 `AutoOpen` 全部代码；删除 `del temp.exe` 一行。
4. 在 `objExec = objShell.Exec(batPath)` 或其后一行下断点，运行宏；如提示同名文件已存在，先删除 `%APPDATA%\Microsoft\Templates` 下残留的 `temp1`/`temp.bat`。
5. 中断后到模板目录取 `temp.exe`；恢复被删代码、清理宏。
6. 逆向 `temp.exe`：定位校验函数，按位移/异或关系还原参数（示例见 PoC）。

## PoC

```bash
# 枚举 OLE 流并导出未压缩宏源码
python oledump.py sample.docm
python oledump.py -s A3 -v sample.docm > macro.vba
```

```vb
' AutoOpen 关键片段（投放链）
Set fso = CreateObject("Scripting.FileSystemObject")
Set objShell = CreateObject("WScript.Shell")
...
tempPath = ThisDocument.Path & "\temp1"
Set tempfile = fso.CreateTextFile(tempPath, True)
tempfile.Write xpkdb: tempfile.Close
batPath = ThisDocument.Path & "\temp.bat"
Set batFile = fso.CreateTextFile(batPath, True)
batFile.WriteLine "certutil -decode temp1 temp|certutil -decode temp temp.exe"
batFile.WriteLine "temp.exe " & """" & Result & """"
batFile.WriteLine "del temp.exe"      ' 调试前删除本行以保留样本
batFile.Close
Set objExec = objShell.Exec(batPath)
```

```python
# 逆推示例：常量数组为输入字符左移 6 位
v9 = [4288, 4480, 5376, ...]
print("".join(chr((i >> 6) ^ 7) for i in v9))
```

## 变体与关联

- 静态提取工具可换 `olevba`/`oleid`；遇到 VBA Stomping（源码与 p-code 不一致）时需 `pcodedmp`/`oledump` 看 p-code，见 [[defense-forensics-vba-stomping-source-pcode-mismatch]]。
- `certutil -decode` 释放二次编码样本是常见的宏投放手法（同类见 [[pentest-initial-access-excel-cell-base64-certutil-decode-addins-exec]]）；分析时注意 `-decode`/`-decodehex` 与多次解码。
- 若不需要动态捕获，也可直接在宏里把 `xpkdb` 导出后用脚本双层 Base64 解码；动态断点法的优势是能完整复现参数传递与释放路径。
- 宏被禁用或工程加密更强时，退化为纯静态分析：`oledump`/`olevba --decode` + 对释放物做单独逆向。

## 检测与防御

- 邮件/下载入口用 `olevba`/`oledump` 扫描带宏文档，标记 `AutoOpen`、`CreateTextFile`、`certutil -decode`、`WScript.Shell.Exec` 组合。
- 终端侧禁用宏或仅允许签名宏（受信任位置策略）；监控 `certutil.exe -decode` 与 Office 进程释放/执行可执行文件的行为。
- 分析环境隔离：虚拟机快照、断网运行未知宏，避免直接触发下载或外连。
