---
id: code-analysis-reverse-obfuscation-idapython-decompile-feature-match-multi-string-xor-decrypt
title: IDAPython 伪代码特征匹配批量还原"每串一解密函数"的 XOR 字符串混淆：% 取密钥长度、while 取密文长度、XrefsTo 定位全局密文块
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: idapython-decompile-feature-match-string-xor-decrypt
tags:
- ida
- idapython
- reverse
- obfuscation
- string-encryption
- string-decryption
- xor
- regex
- malware-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1075
  verified_at: '2026-12-11T19:45:54+08:00'
  notes: 已对照原文与2张图片核对；特征集、正则、XrefsTo调用点解析与get_bytes取key+data逻辑一致；脚本为最小化重写未在IDA复跑；--force理由成立（与单函数汇编回溯卡场景不同）
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-idapython-decompile-feature-match-multi-string-xor-decrypt/
draft: false
kb_aliases:
- 多字符串解密函数混淆
- 特征匹配字符串解密
- 伪代码特征匹配批量解密
- IDAPython 批量还原字符串
- key 前缀密文块 XOR 解密
---

## 一句话结论

当字符串混淆器为每段密文生成一个结构相同、仅密钥长度和密文长度不同的 XOR 解密函数，并把"密钥前缀 + 密文"存放在同一个全局数据块中时，可以先用反编译伪代码特征（`^`、`++`、`%`、`while`、`!= 1` 一次性初始化守卫）枚举出全部解密函数，再用正则从 `% <常量>` 取密钥长度、从 `while (v != <常量>)` 取密文长度，最后通过 `XrefsTo` 的调用点伪代码解析出全局数据块地址，按 `data[i] ^= key[i % keylen]` 一次性批量还原所有字符串。

## 原理

- 这类混淆器的生成逻辑是"一字符串一函数"：每个解密函数签名一致（输出缓冲区 + 数据块指针），循环体为逐字节 XOR，密钥按 `i % key_length` 循环使用。函数之间只有两个常量不同——模运算里的密钥长度、`while` 循环条件里的密文长度——因此无法用单一密钥或单一函数地址去批量解密。
- 反编译视角下这些函数的骨架高度一致：`^`（XOR 运算）、`++`（循环自增）、`%`（密钥下标取模）、`while`（长度循环），外加一个 `if (g_flag != 1) { ...; g_flag = 1; }` 的一次性初始化守卫。把这几条特征同时命中作为筛选条件，可以在全部函数里一次性捞出所有解密函数，而不需要人工逐个跟进。
- 密钥长度和密文长度在伪代码里以常量形式暴露：`*(a2 + v2 % 0x10u)` 中的 `0x10` 即密钥长度，`while (v2 != 50)` 中的 `50` 即密文长度。正则直接从反编译文本提取，无需读汇编。
- 数据布局是"密钥前缀 + 密文"共用一个全局块：块首 `key_length` 字节是密钥，紧随其后 `data_length` 字节是密文（函数体里 `a2 + keylen + v2` 的偏移即密钥与密文分界）。因此拿到块起始地址后即可切成密钥与密文两段。
- 块地址不在解密函数内部，而在调用点：调用形如 `decrypt(dst_buf, &data_block)` 或 `decrypt(byte_xxx, &unk_xxx)`。对解密函数做 `XrefsTo` 得到调用者，反编译调用者并截取调用行上下文，用正则 `_([0-9a-fA-F]+)` 从两个实参里提取"解密输出地址"与"密钥+密文块地址"。
- 把上述信息组合起来即可自动模拟解密函数：`get_bytes(block, keylen)` 作密钥、`get_bytes(block + keylen, datalen)` 作密文，逐字节 XOR 后输出明文——整个过程纯静态，不运行样本。
- 边界：该方法的成立前提是解密函数未被内联、仍保留独立函数体且伪代码骨架未变；若混淆器改用不同算法（加减、RC4、查表）、密钥不前置、长度运行时计算或函数被内联/虚拟化，特征会失配，需要改写特征集或退回汇编回溯、动态调试。

## 触发条件

- 样本中存在大量结构相同、仅常量不同的字符串解密函数，且字符串在数据段以密文形式存在（字符串窗口不可见明文）。
- 解密算法为"循环 XOR + 密钥按模循环"的简单形态，反编译后保留 `^`、`++`、`%`、`while` 骨架。
- 密钥与密文连续存放在同一全局数据块内（密钥在前）。
- 使用 IDA 7.x/8.x 且具备反编译能力（Hex-Rays）与 IDAPython（`idaapi.decompile`、`idautils.XrefsTo`、`idaapi.get_bytes`）环境。

## 利用步骤

1. 打开样本，确认字符串窗口为空或只见密文；随意跟进一个疑似解密函数，观察其伪代码骨架与上述特征是否吻合。
2. 编写 `find_all_encode()`：遍历 `idautils.Functions()`，对每个函数执行 `idaapi.decompile()`，用 `'^'`、`'++'`、`'%'`、`'while'`、`'!= 1'` 多特征同时命中筛选，得到全部解密函数地址。
3. 对每个解密函数，从反编译文本提取两个长度：正则 `%\s*(0x[0-9a-fA-F]+|\d+)` 得密钥长度；正则 `while\s*\([^)]*!=\s*(0x[0-9a-fA-F]+|\d+)[^)]*\)` 得密文长度。
4. 用 `idautils.XrefsTo(func)` 枚举调用点，`idaapi.decompile(xref)` 反编译调用者，定位包含该函数名的调用行，按正则 `_([0-9a-fA-F]+)` 解析两个实参，分别得到解密输出地址和"密钥+密文"块地址。
5. 用 `idaapi.get_bytes(block, keylen)` 读密钥、`idaapi.get_bytes(block + keylen, datalen)` 读密文，按 `out[i] = data[i] ^ key[i % len(key)]` 解密并打印。
6. 人工抽检输出是否为可读字符串；对解析失败的函数（多交叉引用取错、实参经寄存器中转、反编译失败）打印地址并单独跟进，不要硬套。
7. 确认结果后可将明文批量写入注释或导出，继续分析后续逻辑。

## PoC

最小化核心（IDA 8.x，Hex-Rays 反编译可用；函数名与正则随样本调整）：

```python
import re
import idaapi
import idautils

def find_decrypt_funcs():
    feats = ('^', '++', '%', 'while', '!= 1')
    out = []
    for ea in idautils.Functions():
        code = str(idaapi.decompile(ea))
        if all(f in code for f in feats):
            out.append(ea)
    return out

def get_lengths(ea):
    code = str(idaapi.decompile(ea))
    m_key = re.search(r"%[\s]*(0x[0-9a-fA-F]+|\d+)", code)
    m_data = re.search(r"while\s*\([^)]*!=\s*((?:0x[0-9a-fA-F]+)|\d+)[^)]*\)", code)
    keylen = int(m_key.group(1), 0) if m_key else None
    datalen = int(m_data.group(1), 0) if m_data else None
    return keylen, datalen

def get_block_addr(func_ea):
    name = idaapi.get_func_name(func_ea)
    for ref in idautils.XrefsTo(func_ea):
        code = str(idaapi.decompile(ref.frm))
        for line in code.splitlines():
            if name in line:
                args = line[line.find('('):line.rfind(')') + 1].split(',')
                addrs = [int(x, 16) for x in re.findall(r"_([0-9a-fA-F]+)", line)]
                if len(addrs) >= 2:
                    return addrs[-1]  # 最后一个实参：密钥+密文块
    return None

def decrypt_all():
    for func in find_decrypt_funcs():
        try:
            keylen, datalen = get_lengths(func)
            block = get_block_addr(func)
            if not (keylen and datalen and block):
                continue
            key = idaapi.get_bytes(block, keylen)
            data = idaapi.get_bytes(block + keylen, datalen)
            plain = bytes(b ^ key[i % keylen] for i, b in enumerate(data))
            print(hex(func), plain)
        except Exception as e:
            print("error:", hex(func), e)

decrypt_all()
```

原文样本（miniz.c 压缩工具 demo）实测该流程可批量还原 `11.0.2`、`miniz.c`、`rb`/`wb`、各种错误提示等上百条字符串；本卡不运行样本，脚本按原文逻辑最小化重写。

## 变体与关联

- 变体（密文分界偏移）：函数体里密文偏移可能写成 `a2 + 16 + v2` 这样的硬编码常量，与 `%` 后的密钥长度相同；若不一致需要以函数体里的实际偏移为准。
- 变体（多交叉引用）：同一解密函数被多处调用时，取第一个交叉引用的实参可能不对；应遍历全部调用点，按块地址去重后再解密。
- 变体（实参中转）：调用前经寄存器/临时变量中转、或输出缓冲区与数据块顺序颠倒时，正则会取错参数，需要按伪代码实际形态调整解析规则。
- 变体（特征漂移）：不同混淆器/编译器版本的函数骨架不同，特征集要随之调整；更稳妥的是"特征筛选 + 全量人工抽检"。
- 关联：[[tools-ida-xor-string-call-arg-backtrack-decrypt]]（不依赖反编译、在汇编层回溯 `lea rdx`/`mov r8d` 参数批量 XOR 解密的做法，适用于伪代码不可用或函数被内联的场景）、[[code-analysis-reverse-obfuscation-xorstringsnet-automated-decrypt]]（另一类 .NET 字符串表定位与 XOR 还原）、[[code-analysis-reverse-obfuscation-latrodectus-string-decrypt]]、[[code-analysis-reverse-obfuscation-ollvm-string-decrypt-frida]]（动态 dump 路线）。

## 检测与防御

- 检测（分析侧）：样本存在大量"签名相同、仅常量不同"的小函数且被反复调用；数据段有成片高熵短块且块首字节被当作循环密钥使用；反编译骨架固定为 XOR + 自增 + 取模 + 定长 while。
- 防御（防守侧）：字符串加密只提高静态分析成本，不构成安全边界；EDR/沙箱应关注解密完成后的内存字符串与随后出现的 API 调用、网络外联。
- 对自身软件：不要用硬编码 XOR/自写轻量算法保护密钥、凭据类字符串；至少使用成熟加密库并配合密钥管理，且不要假设混淆能替代权限控制。
- 边界：该方法依赖 Hex-Rays 反编译成功与函数未内联；遇到碎片化/内联/虚拟化混淆时需结合汇编回溯或动态调试交叉验证。
