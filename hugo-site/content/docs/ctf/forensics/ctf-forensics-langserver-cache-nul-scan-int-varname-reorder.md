---
id: ctf-forensics-langserver-cache-nul-scan-int-varname-reorder
title: C/C++ language server 索引 cache 原始字节扫描：按 0x00 边界取前置可打印串，筛出 `int <字母>` 局部变量声明并按偏移排序，补全遗漏声明拼出 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: ccls-cache-nul-scan-int-varname-reorder
tags:
- forensics
- ctf
- langserver
- ccls
- cache
- blob
- nul-scan
- string-extract
- variable-name
- reorder
- python
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:46:56+08:00'
  notes: 已对照原文全文与关键放大图（02_big 排序表：偏移 9e20-9e50 与 int l/e/s... 逐项一致；05_bottom）核对：解压 blob、按 0x00 边界向前回扫可打印串并取 NUL 后 10 字节十六进制上下文、筛含 int 声明、按偏移排序拼字母序列、另找遗漏 int 声明补首字母、原文 Python2 扫描脚本均与原文一致。按要求净化：原 flag 原值（单字母序列拼接串）及单字母声明实例已改为占位符（<字母n>/int a 等），与原值无关；无比赛/题名/团队名。dedup 候选 cpp-langserver-cache-deserialize-tostring 为同 artifact 另一解法（反序列化+ToString 注释），非同一条链。未本地复跑。
url: /docs/ctf/forensics/ctf-forensics-langserver-cache-nul-scan-int-varname-reorder/
draft: false
kb_aliases:
- blob 字节扫描 int 变量声明
- 按 0x00 边界提取变量名
- 变量名字母排序重组 flag
- 索引 cache 局部变量名排序
- int 声明 排序 拼 flag
---

## 一句话结论

给到 C/C++ language server（ccls）的索引 cache 二进制文件（原文称解压 blob）时，可以不必逆格式或还原源码：脚本遍历每个 `0x00` 字节，从该处向前回扫连续可打印字符（遇非可打印即停）得到紧贴 NUL 的字符串，再取 NUL 之后 10 字节作上下文，筛出含 `int ` 的局部变量声明（`int a`、`int b`、`int c` ……）；按偏移排序后，各声明名的单字母依序连成 flag 主体，再在别处找到列表里漏掉的 `int <字母>` 补在最前，拼出完整 flag。

## 原理

- **cache 里的变量名布局**：language server 的索引缓存把符号/局部变量名以 NUL 结尾的可打印 ASCII 串存进符号表区域（原文命中地址集中在 0x9e20–0x9e50 一带，相邻记录常只隔 2 字节，NUL 后紧跟若干字节的结构元数据），因此声明文本 `int a`、`int b` 等可以在原始字节里直接看到。
- **扫描脚本**：外层遍历全部字节，遇到 `con[i] == 0` 时：(1) 取 `i..i+9` 共 10 字节做十六进制上下文（脚本按逆序拼成一行，用来对照偏移与排序）；(2) 从 `i-1` 向回走，只要字符落在可打印区 `0x20..0x7e` 就前插进 `outstr`，遇到非可打印字节即停；(3) 若 `len(outstr) > 1` 且含 `int ` 就打印「十六进制上下文 + outstr」。
- **排序还原**：把输出按十六进制列（偏移）排序，得到按源码顺序排列的单字母变量名序列（原文拼成 flag 主体；原值不录，下同）。
- **「变量定义有问题」**：只看这份列表，字母串不构成完整 flag——原文随后在 blob 里找全所有 `int` 定义，发现还有一个 `int <字母>` 不在排序结果里（位置/长度让它没被脚本筛出），把它补在开头，组合成完整 flag。
- **为什么成立**：编译器前端索引按源码顺序保存局部变量，NUL 结尾的名字 + `int ` 关键字给了很高的信噪比；不用反序列化 cache 格式，靠 NUL 边界的可打印串 + 关键字过滤就能把「按顺序排列的变量名」这条隐藏信道读出来。

## 触发条件

- 拿到含符号/变量名表的二进制 cache/blob（如 C++ language server 索引 cache），没有原始源码；
- 变量声明名以 NUL 结尾的可打印串存储、且按源文件顺序排列，名字本身能拼出 flag（单字母或词）；
- 能运行脚本对 blob 做字节级扫描。

## 利用步骤

1. 解压得到 blob。
2. 跑扫描脚本：对每个 `0x00` 向前回扫可打印串、向后取 10 字节上下文，筛出含 `int ` 的行。
3. 按十六进制列（偏移）排序，读每个 `int <字母>` 的变量名，连成字母串。
4. 发现字母串不完整：在 blob 中搜其余 `int ` 定义，找到遗漏的 `int <字母>`，按语义补到最前（原文：组合起来得到 flag）。
5. 若变量名顺序不可靠或想还原完整源码，可改用该 language server 自身的反序列化/ToString 接口导出 JSON 再按 `spell`/`extent` 还原（见关联卡）。

## PoC

```python
# 按 0x00 边界提取 “int <name>” 声明（整理自原文，Python 2 风格）
f = open('blob', 'rb')
con = f.read()
for i in range(len(con)):
    if ord(con[i]) == 0:
        outstr = ''
        hexstr = ''
        for j in range(10):
            if i + j < len(con):
                hexstr = '%02x ' % ord(con[i + j]) + hexstr
        for j in range(i):
            ch = ord(con[i - 1 - j])
            if 0x20 <= ch < 0x80:
                outstr = chr(ch) + outstr
            else:
                if len(outstr) > 1 and outstr.find('int ') >= 0:
                    print hexstr + outstr
                break
```

```text
# 排序后的节选（十六进制列为 NUL 后 10 字节的逆序上下文；变量名单字母为原文实例，已以占位符代替）：
9e 20 ... int <字母1>
9e 22 ... int <字母2>
9e 24 ... int <字母3>
9e 26 ... int <字母4>
9e 2c ... int <字母5>
9e 2e ... int <字母6>
9e 30 ... int <字母7>
9e 38 ... int <字母8>
9e 3a ... int <字母9>
9e 3c ... int <字母10>
9e 3e ... int <字母11>
9e 40 ... int <字母12>
9e 4a ... int <字母13>
9e 4c ... int <字母14>
9e 4e ... int <字母15>
9e 50 ... int <字母16>
# 另在别处找到遗漏的 int <字母>，补在最前拼出完整 flag（原文给出 flag 串，原值不录）
```

## 变体与关联

- 关联：[[ctf-forensics-cpp-langserver-cache-deserialize-tostring-source-comment-recover]]（同类 cache 文件的另一解法：用 language server 自身的反序列化 + ToString 导出 JSON，按 `spell`/`extent`/`comments` 还原源码并从注释读 flag）。
- 变体：同类「cache/调试信息里符号名按地址排序」思路可用于 DWARF、PDB、编译索引等；若变量名不是单字母或顺序不可靠，可结合 `spell` 行列信息还原原文。
- 边界：cache 中名称被压缩/加密，或变量名不带 `int ` 前缀（结构体成员、无类型前缀的符号）时，该关键字筛选失效。

## 检测与防御

- 题目/复盘侧：发布索引 cache 或编译产物前确认是否含源码符号、注释等敏感信息。
- 取证侧：对未知二进制先做 NUL 边界可打印串提取（类似 `strings` 但带上下文与关键字过滤），常能快速定位结构化文本。
- 变体提醒：NUL 后 10 字节上下文和 `len(outstr) > 1` 这类阈值会漏记录，排序后应先检查数量/完整性，再决定是否换个窗口重扫。
