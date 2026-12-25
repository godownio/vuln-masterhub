---
id: code-analysis-reverse-windows-msdelta-pa30-zero-hash-bypass
title: Windows MSDelta PA30 差分补丁格式：改写头部校验算法为零校验，绕过源数据 MD5 校验并用 ApplyDeltaB 还原数据
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: msdelta-pa30-header-zero-hash-patch-bypass
tags:
- windows
- reverse-engineering
- msdelta
- pa30
- patch-format
- hash-bypass
- bisection
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1084
  verified_at: '2026-12-12T18:07:49+08:00'
  notes: 已对照原文与图13/14/15核对：GetDeltaInfoB输出TargetSize=28/alg=0x8003/hashSize=16/hash=Seveneatsthehash、remove_hash保留前14字节拼接\xc8\x11\x02与delta[36:]、ApplyDeltaB还原后XOR出flag均一致；零校验描述符为目标大小28下的变长编码已在卡中说明
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-msdelta-pa30-zero-hash-bypass/
draft: false
kb_aliases:
- MSDelta 差分补丁
- PA30 格式
- ApplyDeltaB
- CreateDeltaB
- GetDeltaInfoB
- 零校验绕过哈希
- delta patch hash bypass
---

# 一句话结论

Windows `msdelta.dll` 的差分补丁（PA30 格式）在应用前会用头部声明的哈希算法（如 `0x8003` = CALG_MD5）校验**源数据**；由于差分/压缩数据本身与哈希算法无关，攻击者或分析者可以保留头部前 14 字节、把“校验算法 + 目标大小”改写为零校验描述符（本例 `\xc8\x11\x02`）、再拼接原 delta 数据段，构造出跳过哈希校验的补丁，交给 `ApplyDeltaB` 即可在源数据不匹配的情况下强行还原出目标数据；配合程序里“还原结果 XOR 校验数组”的逻辑即可逆出 flag。

# 原理

- **MSDelta 与 PA30**：`msdelta.dll` 提供 `CreateDeltaB`（由源文件与目标文件生成差分补丁）、`ApplyDeltaB`（把补丁应用到源数据得到目标）、`GetDeltaInfoB`（解析补丁头）、`DeltaFree`。补丁以 `PA30` 魔数开头，头部包含时间信息、`0x18 0x23` 版本/定位字节、校验算法与原数据大小（变长整数）、校验值长度、校验值，之后是差分/压缩数据。
- **哈希校验的位置**：`ApplyDeltaB` 会按头部 `TargetHashAlgId` 对传入的源数据计算哈希并与 `TargetHash` 比较，不一致返回失败（错误码 0xD 一类）。设计目的是防止把补丁应用到错误版本的文件。
- **结构独立性**：头部哈希只用于校验源数据，差分/压缩数据的编码方式与之无关。因此把头部改为“零校验/无哈希”并在头部与数据段之间重排（去掉 4 字节算法/大小、2 字节哈希长度、16 字节 MD5，换成 3 字节零校验描述符），数据段原样保留即可让 `ApplyDeltaB` 跳过校验直接还原。
- **本例的触发**：程序对一个硬编码 PA30 补丁调用 `ApplyDeltaB`，并把用户输入 flag 的一部分当源数据；补丁中的 16 字节哈希被改成 ASCII 字符串 `Seveneatsthehash`（并非源数据的真实 MD5），正常应用必然失败，程序提示“给一次修补哈希的机会”并读取 32 个 hex 字符填进补丁哈希字段——但攻击者不知道 flag，无法算出正确 MD5，于是转向改哈希算法为 0 绕过校验。
- **还原后的用途**：`ApplyDeltaB` 成功后得到 `Seven says you're right!!!!` 一类的目标数据，程序再把它作为 XOR 密钥与硬编码校验数组逐字节比较/还原，从而恢复 flag；类似的“补丁输出参与二次校验”在设计逆向题或补丁分析时很常见。
- **取证/攻防意义**：Windows 更新使用 MSU/PA30 差分补丁；理解头部与校验算法字段可以在离线分析、补丁篡改、版本错配场景中判断补丁是否被改过，也说明“哈希校验”不能替代签名（校验和可被重写为零校验）。

# 触发条件

- 目标程序或分析对象使用 `msdelta.dll` 的 `ApplyDeltaB` 处理 PA30 补丁，且补丁文件/源数据可控或可离线获取。
- 补丁头部声明的哈希算法与校验值可被修改（补丁未做额外签名/外层校验）。
- 需要还原的目标数据仅依赖差分数据，不依赖哈希校验通过（即差分数据完整）。
- 若程序要求提供哈希：攻击者无法计算源数据哈希时，可改补丁头为零校验绕过。

# 利用步骤

1. 用 `GetDeltaInfoB` 解析补丁头，读取 `TargetSize`、`TargetHashAlgId`、`TargetHash.HashSize/HashValue`（本例 alg=0x8003、hashSize=16、hash 值为 ASCII `Seveneatsthehash`）。
2. 按 PA30 布局定位头部与数据段边界：前 14 字节为 `PA30 + 8 字节时间 + 0x18 0x23`，其后是变长的“校验算法 + 目标大小”、2 字节哈希长度、哈希值，最后是差分数据。
3. 构造零校验头：保留前 14 字节，追加本样本对应“算法 0 + 目标大小”的 3 字节描述符 `\xc8\x11\x02`，再拼接从原 `16 + 4 + hashSize` 偏移开始的差分数据（本例 36 字节之后）。
4. 用 `ApplyDeltaB(NULL, &Source, &Delta, &Output)` 应用修改后的补丁；`GetDeltaInfoB` 可再次确认算法字段已变为零校验。
5. 对还原结果按程序逻辑做异或/校验，恢复目标数据或 flag。

# PoC

Python（ctypes）关键结构，原文做法：

```python
import ctypes
from ctypes import windll, wintypes, c_uint64, cast, POINTER, Union, c_ubyte, LittleEndianStructure, byref, c_size_t

class DELTA_INPUT(LittleEndianStructure):
    class U1(Union):
        _fields_ = [('lpcStart', wintypes.LPVOID), ('lpStart', wintypes.LPVOID)]
    _anonymous_ = ('u1',)
    _fields_ = [('u1', U1), ('uSize', c_size_t), ('Editable', wintypes.BOOL)]

class DELTA_OUTPUT(LittleEndianStructure):
    _fields_ = [('lpStart', wintypes.LPVOID), ('uSize', c_size_t)]

ApplyDeltaB = windll.msdelta.ApplyDeltaB
ApplyDeltaB.argtypes = [c_uint64, DELTA_INPUT, DELTA_INPUT, POINTER(DELTA_OUTPUT)]
ApplyDeltaB.restype = wintypes.BOOL

def apply_patch_to_buffer(inbuf, patch):
    ds = DELTA_INPUT(); ds.lpcStart = cast(inbuf, wintypes.LPVOID)
    ds.uSize = len(inbuf); ds.Editable = False
    dd = DELTA_INPUT(); dd.lpcStart = cast(patch, wintypes.LPVOID)
    dd.uSize = len(patch); dd.Editable = False
    out = DELTA_OUTPUT()
    if not ApplyDeltaB(0, ds, dd, byref(out)):
        raise OSError(windll.kernel32.GetLastError())
    return bytes((c_ubyte * out.uSize).from_address(out.lpStart))

def remove_hash(delta, zero_descriptor=b'\xc8\x11\x02', hash_size=16):
    # 保留 PA30+时间+0x18 0x23（14 字节），换成零校验描述符，再接差分数据段
    return delta[:14] + zero_descriptor + delta[16 + 4 + hash_size:]
```

`\xc8\x11\x02` 为本样本（目标大小 28）下“哈希算法=0（零校验）+ 目标大小”的变长编码；目标大小不同时应按 PA30 变长整数规则生成对应描述符，或用 `CreateDeltaB` 以 `hashAlg=0` 生成样本参照。

# 变体与关联

- 用 `CreateDeltaB` 以 `TargetHashAlgId=0` 生成“零校验补丁”作为模板，可快速得到不同目标大小下的头部字节。
- 同样的“改哈希算法字段绕过校验”思路适用于其他带完整性头的差分/补丁格式（如某些固件差分升级包）；若补丁有外层签名，改头会导致签名失效。
- 还原结果若参与异或/校验，可先用已知源数据（如题面固定前缀）应用补丁，拿到目标数据后再反推未知部分。
- 关联：[[code-analysis-reverse-windows-graphite-customui-40444-cab-cplapplet-loader]]（Windows 更新/补丁载体分析）、[[code-analysis-reverse-unpacking-pyinstaller-appended-zip-footer-dropper]]（资源/补丁格式解析的逆向思路）。

# 检测与防御

- 检测：PA30 补丁头部 `TargetHashAlgId` 为 0 或未知值、哈希长度为 0、头部与数据段边界异常；补丁文件哈希与厂商发布值不一致。
- 防御：对补丁/更新包使用数字签名而非仅头部哈希校验，并在应用前校验签名与来源；`ApplyDeltaB` 前由调用方自行验证源数据哈希；更新通道做证书固定与完整性保护。
