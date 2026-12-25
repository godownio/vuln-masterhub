---
id: code-analysis-reverse-unpacking-py2exe-unpy2exe-pyc-recover
title: py2exe 打包样本还原：strings 认 PY2EXE_VERBOSE/PYTHON27.DLL，unpy2exe 抽取 PYC 再反编译出 Python 源码
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: py2exe-unpy2exe-pyc-extract-decompile
tags:
- reverse
- unpacking
- py2exe
- python
- pyc
- pe
- windows
- malware-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1364
  verified_at: '2026-12-18T15:11:22+08:00'
  notes: 已对照原文全文与img04-05核对：8MB svchost1.exe、IDA strings 的 PYTHON27.DLL/PY2EXE_VERBOSE/PYTHONINSPECT/frozen/zlib.pyd/initzlib/ZLIB.PYD/Py_Initialize/PyRun_SimpleString/Py_Finalize/Py_GetPath/<pythonlib> 均与截图一致；unpy2exe 抽 pyc 反编译得到含 findip/scansmb/scan2/validate/check_thread/smb_pwn 的 python MS17-010/弱口令脚本，与原文一致；uncompyle6 等反编译工具为分析补充。原文无受影响版本与 CVE；无来源/URL残留。
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-py2exe-unpy2exe-pyc-recover/
draft: false
kb_aliases:
- py2exe 解包
- unpy2exe 用法
- py2exe 样本还原
- PY2EXE_VERBOSE 特征
- py2exe pyc 提取
- py2exe 转 exe 逆向
---

## 一句话结论

一个 8MB 的 Windows PE 在 strings 里出现 `PYTHON27.DLL`、`PY2EXE_VERBOSE`、`PYTHONINSPECT`、`frozen`、`zlib.pyd`、`Py_Initialize`、`PyRun_SimpleString`、`Py_Finalize` 等特征，说明它是 py2exe 打包的 Python 2.7 程序：用 unpy2exe 从 exe 里抽出 `.pyc`，再反编译（uncompyle6/decompyle3 对应 2.7 版本）就还原出源码（本例还原出的是一个 MS17-010 扫描 + SMB 弱口令传播的 Python 蠕虫）。

## 原理

- **py2exe 的产物结构**：py2exe 把入口脚本编译成 pyc（打包进 exe 资源/数据段），并随 exe 带上 Python 运行时（`PYTHON27.DLL`、`zlib.pyd` 等）与 py2exe 自己的 bootstrap（字符串常见 `PY2EXE_VERBOSE`、`frozen`、`<pythonlib>`、`PYTHONINSPECT`）；运行时由 exe 内嵌 bootstrap `Py_Initialize` → `PyRun_SimpleString` 把入口 pyc 跑起来。
- **为什么可还原**：py2exe 只打包字节码，不做加密；.pyc 与 Python 版本绑定，但字符串里的 `PYTHON27.DLL` 直接提示 2.7，反编译工具选对应版本即可。unpy2exe 会解析 py2exe 生成 exe 的尾部/资源，把内嵌的 pyc 抽出来保存。
- **识别信号（IDA Strings）**：`PYTHON27.DLL`、`PY2EXE_VERBOSE`、`PYTHONINSPECT`、`frozen`、`<pythonlib>`、`zlib.pyd`、`initzlib`、`ZLIB.PYD`、`Py_Initialize`、`PyRun_SimpleString`、`Py_Finalize`、`Py_GetPath`（原文截图里这些字符串出现两次，是 py2exe bootstrap 的典型形态；普通 `pyinstaller` 则有 `PYZ`、`MEI` 等不同特征）。

## 触发条件

- 目标为 Windows PE，体积明显偏大（内嵌 Python 运行时，本例 8MB）；
- strings 能看到 py2exe 特征字符串（PY2EXE_VERBOSE / PYTHONxx.DLL / zlib.pyd / Py_Initialize 等）；
- 拿到样本文件可离线处理（不需要运行）。

## 利用步骤

1. `strings` 看特征：`PY2EXE_VERBOSE`、`PYTHON27.DLL`、`PYTHONINSPECT`、`zlib.pyd`、`Py_Initialize`、`PyRun_SimpleString` → 判定 py2exe + Python 2.7。
2. 用 unpy2exe 处理 exe：`unpy2exe <sample>.exe` → 在当前目录生成从 exe 里抽出的 `.pyc`（py2exe 的入口脚本/库模块）。
3. 用与 Python 2.7 匹配的反编译工具（uncompyle6 / decompyle3 的 2.7 分支）把 pyc 反编译成 `.py`：`uncompyle6 -o out <extracted>.pyc`。
4. 打开还原出的 .py 读逻辑：原文样本得到 `findip`、`scansmb`、`scan2`、`validate`、`check_thread`、`smb_pwn` 等函数（Python 版 MS17-010 扫描 + SMB 弱口令 + p.bat 投递）。
5. 若抽出的 pyc 反编译报错，先确认 Python 版本（PYTHON27.DLL → 2.7）并换对应版本工具；无法反编译时退一步用 `dis`/16 进制看常量。

## PoC

无独立 PoC；下列为分析用命令（在分析机离线执行，不运行样本）：

```bash
strings -a svchost1.exe | grep -iE "py2exe|PYTHON27|PYTHONINSPECT|zlib.pyd|Py_Initialize|PyRun_SimpleString|Py_Finalize"
# -> PYTHON27.DLL / PY2EXE_VERBOSE / frozen / zlib.pyd / Py_Initialize / PyRun_SimpleString / Py_Finalize ...
unpy2exe svchost1.exe            # 抽出 pyc 到当前目录
uncompyle6 -o out svchost1.pyc   # Python 2.7 字节码反编译回 .py
```

```python
# 还原后脚本里可见的关键函数（原文摘录）
def validate(ip):
    ...
    if PSEXEC(ee2, dl, 'cmd.exe /c c:\\windows\\temp\\svchost.exe', u, p, d).run(ip):
        print 'SMB Succ!'

def smb_pwn(conn, arch):
    ...
    smb_send_file(smbConn, eb, 'c', '/installed.exe')
```

## 变体与关联

- 关联：[[code-analysis-reverse-unpacking-pyinstaller-carchive-pyz-extract]]（PyInstaller 的 CArchive/PYZ 抽取，py2exe 的姊妹题型）、[[code-analysis-reverse-unpacking-pyinstaller-key-encrypted-pyz-pyc-decrypt]]、[[code-analysis-reverse-unpacking-pyc-disguised-as-py-magic-version-triage]]、[[code-analysis-reverse-unpacking-pyc-bytecode-junk-remove-co-code-length]]、[[pentest-c2-msf-python-payload-py2exe-pyinstaller-exe-av-bypass]]（用 py2exe 打包的攻方视角）。
- 变体：py2exe 打包后仍可用 `pyinstxtractor` 类工具？— 否；py2exe 不是 CArchive 结构，优先 unpy2exe 或手工找 `PYTHONSCRIPT`/附加 zip；打包产物被加壳时先脱 PE 壳再找 pyc 特征；Python 3 的 py2exe 版本改看 `python3x.dll` 特征。
- 检测要点：YARA/静态规则匹配 `PY2EXE_VERBOSE`、`PYTHON27.DLL`、`<pythonlib>`、`PYTHONINSPECT`；对异常大的 svchost.exe/svchost1.exe 类进程做来源确认（本例冒名 svchost）。

## 检测与防御

- 静态查杀：在 PE 中检测 py2exe 引导特征（PY2EXE_VERBOSE、frozen、Py_Initialize），或 EDR 上对“伪装系统进程名但不带微软签名”的进程告警；
- 对 py2exe/PyInstaller 产物不必只看打包层：样本本体可能是不加密的 Python 源码，防守方可同样反编译做规则（如 `smb_pwn`、`PSEXEC`、`mshta`、`v.beahh.com` 等）；
- 运行时：监控异常 `svchost.exe`（不在 `C:\Windows\System32` 路径、无微软签名、父进程非 services.exe）与它派生的 `cmd.exe /c c:\windows\temp\svchost.exe`。
