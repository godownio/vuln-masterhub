---
id: code-analysis-reverse-unpacking-pyc-disguised-as-py-magic-version-triage
title: 伪装成 .py 的 pyc：Non-UTF-8 SyntaxError 时读头 4 字节 magic（如 CB 0D 0D 0A=3.12）判定 CPython 版本，再用匹配版本解释器/反编译工具还原
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: pyc-magic-version-triage-disguised-python-script
tags:
- python
- pyc
- malware-analysis
- triage
- magic-number
- version-fingerprint
- decompiler
- evasion
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1048
  verified_at: '2026-12-10T16:53:34+08:00'
  notes: 已对照原文全文与全部27张图片核对：03/05 python3.11.3/3.13.0运行sample.py均报Non-UTF-8 SyntaxError(\xcb)，04 python3.12.0可执行并跑出Early Bird APC注入notepad输出，06头4字节CB 0D 0D 0A与flags 00 00 00 00与卡片PoC一致，07 Pylingual显示Bytecode version 3.12.0rc2(3531)，08/09内存中RC4解密器(noVOMsCG)与CyberChef流程，10-13 VirtualAlloc/拷贝/解密出MZ PE(ole32/wininet/mscoree)，14/15 AmsiScanBuffer/WldpQueryDynamicCodeTrust字符串，16/17手工PE加载与入口执行，19/23 NtAllocateVirtualMemory/NtResumeThread syscall，20/21 AES-CBC+XOR(0xB45D8B06E4723BB4/0x540AC95EC9E13CC0)解密，26 dnSpy Settings.aes256逐字段解密，27配置(kenanachy.duckdns.org:7878)，28证书Subject CN=DcRAT。magic表3.8-3.12与原文一致、3.13=F3 0D 0D 0A按公开CPython magic补充无误。其余阶段(RC4加载器/AMSI/WLDP/EarlyBird APC/DcRAT配置)均已被既有卡覆盖，跳过成立。卡片无来源/作者/URL泄漏；受影响版本属分析对象特征而非组件漏洞，未填affected_versions。
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-pyc-disguised-as-py-magic-version-triage/
draft: false
kb_aliases:
- .py 实为 pyc
- pyc magic 版本识别
- Non-UTF-8 code starting with
- CB 0D 0D 0A Python 3.12
- 版本门控加载
- pyc 伪装脚本分析
---

## 一句话结论

拿到后缀是 `.py`、但 Python 3.11/3.13 等版本运行即报 `SyntaxError: Non-UTF-8 code starting with '\xcb' ... no encoding declared` 的“脚本”时，应先用十六进制查看头 4 字节：`CB 0D 0D 0A` 是 CPython 3.12 的 pyc magic，说明文件其实是编译后的 pyc（攻击者用 .py 后缀伪装、且只有匹配版本的 python.exe 能加载）；按 magic 表判定版本后，用对应版本的 Python 运行/动态调试，并用适配该字节码版本的反编译器（如匹配版本的 `decompyle3`/`pycdc`/PyLingual 类服务）还原源码，才能继续后续 shellcode/加载器分析。

## 原理

- **pyc 也是二进制**：CPython 编译产物前 4 字节为 magic number，后接 4 字节 flags（PEP 552）与序列化的 code object；文本编辑器/部分平台会把它当脚本展示出大量乱码或编码数据。
- **magic 与版本一一对应**：不同 CPython 版本的 magic 不同（见下表），解释器在读取 pyc 时会校验 magic 与自己是否匹配；因此同一个伪装文件只在特定小版本上被接受，其余版本把首字节 0xCB 当作文本编码错误抛出 Non-UTF-8 SyntaxError。这种“版本门控”本身就是规避：只有装了对应 Python 的机器才会触发恶意逻辑，分析环境版本不对则看不到行为。
- **版本号还可能藏在 code object 里**：部分反编译器/工具会在头注释中输出 bytecode version（如 `3.12.0rc2`）与内部文件名，可交叉确认。
- **反编译要匹配字节码版本**：不同版本的 opcode 表不同，跨版本反编译会失败或输出错误结构；优先用与 magic 一致的 Python 环境运行 `dis`/`pycdas`/对应反编译器。
- **常见 magic 速查（x86_64 小端写入文件后的 4 字节）**：
  - Python 3.8：`55 0D 0D 0A`；3.9：`61 0D 0D 0A`；3.10：`6F 0D 0D 0A`；3.11：`A7 0D 0D 0A`；3.12：`CB 0D 0D 0A`；3.13：`F3 0D 0D 0A`（随版本/构建可能有差异，以实际 magic 表为准）。
  - 老版本 2.7 为 `03 F3 0D 0A` 等，遇到杂乱“脚本”可先查 magic 表。

## 触发条件

- 获得的后缀 `.py` 文件在常规 Python 版本下报 Non-UTF-8/编码类语法错误，或内容以大量不可读字节/Base64 串为主。
- 目标样本确实为 pyc（可能是恶意加载器、加密 shellcode 引导器），需要还原逻辑。
- 分析环境能安装/使用匹配版本的 CPython（3.12.x 等）与对应反编译工具。

## 利用/分析步骤

1. 十六进制查看文件头 4 字节（`xxd`/010/`python -c` 读 bytes），对照 magic 表确定 CPython 版本；同时看 flags 字段与后续是否像 code object（含文件名、常量表字符串）。
2. 用匹配版本的 python.exe 直接运行样本（隔离环境/沙箱），确认其行为（如创建 notepad.exe、注入 shellcode）；或在调试器中在关键 API（VirtualProtect/VirtualAlloc）下断点抓 shellcode。
3. 用匹配版本的反编译工具还原源码；若被混淆（exec 字符串拼接、类名伪装），继续解出下一层载荷（RC4/Base64/AES 等）。
4. 记录版本门控特征（magic、内部文件名、编译时间戳）作为样本家族/构建面的识别点。
5. 若无法安装匹配版本，可先按 opcode 版本选择 `pycdas` 反汇编常量与 viper 字节码，至少提取字符串与嵌套载荷。

## PoC

```text
# 头 4 字节示例（Python 3.12 pyc，伪装为 sample.py）
CB 0D 0D 0A 00 00 00 00 02 23 AC 67 4E C3 47 00 ...
^ magic      ^ flags   ^ ... serialized code object

# Python 3.11 / 3.13 运行 -> 报错
SyntaxError: Non-UTF-8 code starting with '\xcb' in file sample.py on line 1,
but no encoding declared; see https://peps.python.org/pep-0263/ for details

# Python 3.12 运行 -> 正常加载执行（恶意逻辑触发）
```

```python
# 快速判型
data = open('sample.py','rb').read(4)
print(data.hex())   # cb0d0d0a -> CPython 3.12
```

## 变体与关联

- 变体：`.py` 后缀放置 marshal 序列化的 code object（无 pyc 头）、或被 PyInstaller 打包的 pyz/pyc（密钥加密），需先解包/解密再按版本反编译。
- 变体：攻击者修改 magic 或加壳使解释器报错，需修复 magic 才能运行；或利用 `sys.version_info` 判断后才释放后续载荷。
- 关联：[[code-analysis-reverse-unpacking-pyc-bytecode-junk-remove-co-code-length]]（pyc 去花恢复）、[[code-analysis-reverse-unpacking-pycdas-constants-key-disassembly]]（常量/密钥提取）、[[code-analysis-reverse-unpacking-pyinstaller-key-encrypted-pyz-pyc-decrypt]]（打包器加密载荷）、[[ctf-misc-pyc-magic-dict-pseudo-zip-des-bruteforce]]（pyc magic 相关 CTF 技巧）。
- 边界：仅有 pyc 而无匹配版本/工具时只能字节码级分析；样本若对 code object 做加密/压缩则不适用直接反编译。

## 检测与防御

- 检测：文件后缀与内容 magic 不一致（`.py` 开头为各版本 pyc magic）；同名脚本在不同 Python 版本上行为不同（报 Non-UTF-8）；进程为 python.exe 但创建 notepad 等异常子进程、调用 VirtualProtect/VirtualAlloc 等注入相关 API。
- 检测（终端）：EDR 监控 python.exe 的 `VirtualProtect` + `ctypes` 回调执行、`CreateProcess(CREATE_SUSPENDED)`+`QueueUserAPC` 组合。
- 防御：邮件/下载网关按 magic 而非扩展名识别可执行/字节码；限制非白名单 Python 版本的执行；对 Python 进程加载可执行内存做行为告警。
