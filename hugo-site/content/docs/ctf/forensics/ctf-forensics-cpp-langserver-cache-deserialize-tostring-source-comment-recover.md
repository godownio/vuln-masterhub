---
id: ctf-forensics-cpp-langserver-cache-deserialize-tostring-source-comment-recover
title: C++ language server 索引 cache 文件还原源码：用 ccls::Deserialize 加载 cache 并以 ToString 导出 JSON，按 usr2func 的 spell/extent/comments 还原文本，借 int b 的 // flag is here 注释定位并从还原的 int 局部变量声明序列拼出 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: ccls-cache-deserialize-tostring-source-comment-recovery
tags:
- forensics
- ctf
- ccls
- cache
- deserialize
- json
- source-recovery
- comment
- cpp
- language-server
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T02:14:33+08:00'
  notes: 已对照原文 Forensic 题文字、JSON 片段与图 06 核对：ccls::Deserialize 加载 cache、ToString 导出 JSON（usr2func 的 usr/detailed_name/spell/extent/comments/vars 等字段与原文片段一致）、按 spell/extent 还原文本、int b 处注释 flag is here、还原得到 flag，均与原文一致；V1449 复核修正：原文与图 06 只显示注释文本 flag is here（定位提示），并未写 flag 在注释里；结合同题另一 writeup（article 2189）确认 flag 由还原出的单字母局部变量声明名依序拼出，已据此修正卡片标题/结论/原理/步骤/PoC 说明并同步 staging；dedup 复核：新增 related 候选 ctf-forensics-langserver-cache-nul-scan-int-varname-reorder（article 2189 同题另一解法，0.9157，verified，其 verification 亦判同一 artifact 另一解法非同一条链），两卡并列保留；其余候选 new；未本地复现。
url: /docs/ctf/forensics/ctf-forensics-cpp-langserver-cache-deserialize-tostring-source-comment-recover/
draft: false
kb_aliases:
- ccls cache 还原源码
- ccls::Deserialize
- ccls ToString JSON
- usr2func spell extent
- 索引缓存还原注释
- language server cache 解析
---

## 一句话结论

拿到 ccls（C/C++/ObjC language server）的索引 cache 二进制文件、没有原始源码时，不必逆向二进制格式：借用 ccls 自身的 `ccls::Deserialize` 加载 cache，再用 `ToString` 导出 JSON；其中 `usr2func` 等条目带 `detailed_name`、`spell`/`extent`（行:列范围）、`comments` 等字段，按位置即可还原源码文本——`int b;` 处的注释 `// flag is here` 标出 flag 位置；还原出的文本里该处起的一串单字母局部变量声明（`int b;`、`int l;`、`int e;`、`int s;`…）依序拼出 flag。

## 原理

- **ccls 的索引缓存**：ccls 把解析得到的符号、引用和注释序列化保存为 cache 文件；ccls 源码里提供反序列化入口（原文：`ccls::Deserialize`）与转文本接口（`ToString`），能把 cache 读回内存对象并输出成可读 JSON。
- **JSON 结构**：顶层如 `"usr2func": [...]`，每个符号包含 `usr`（唯一符号 id）、`detailed_name`（完整声明如 `bool std::Solution::leafSimilar(std::TreeNode *root1, std::TreeNode *root2)`）、`qual_name_offset` / `short_name_offset` / `short_name_size`、`kind`、`storage`、`hover`、`comments`、`spell`（如 `"38:8-38:19|59306568996318058|2|514"`，行:列起止 + 文件 id 等）、`extent`（`"38:3-46:4|...":` 声明覆盖范围）、`vars`、`uses`、`callees` 等。
- **为什么能还原**：`spell`/`extent` 给出每个符号在源文件中的精确行列区间，`detailed_name` 给出声明内容，`comments` 保存了注释文本——组合起来可以逐符号拼回源码关键行或整段代码；本题在 JSON 的 `comments` 字段里搜到 `flag is here` 定位到 `int b`，再按行列还原该处及其后源码，由单字母局部变量声明名依序拼出 flag。
- **不用逆格式的原因**：ccls 是开源项目，cache 的读写函数就在其源码里；直接调用其反序列化/ToString 比自己解析缓存结构更省事（原文即「通过查看 ccls 代码可以发现 cache 文件是可以加载的」）。

## 触发条件

- 拿到 ccls 索引 cache 文件（如给定或泄露），没有原始源码。
- 能获取/编译 ccls 源码（或修改其 CLI 调用内部反序列化函数）以加载 cache 并 ToString。
- cache 中保存了 comments（未被裁剪）；文件 id 与源文件映射可用。

## 利用步骤

1. 确认文件是 ccls cache（对照 ccls 源码的缓存读写逻辑/版本），必要时在 ccls 源码里搜 cache 相关文件与 `Deserialize`/`ToString`。
2. 写一个小程序/改 ccls CLI：调用 `ccls::Deserialize` 从文件读入 cache，再调用 `ToString` 输出 JSON（原文做法）。
3. 在 JSON 中搜 `comments`，定位 `flag is here` 注释所在符号（`int b`）；同时记录其 `detailed_name`、`spell`、`extent`。
4. 按 `spell`/`extent` 的行列区间还原该处及其后的源码文本：`int b;` 起的一串单字母局部变量声明（b、l、e、s…）依序拼出 flag。
5. 若需更完整上下文，可按 `vars`/`uses`/`callees` 的 usr 关联相邻符号，按行列重排拼出函数或文件片段。

## PoC

无 PoC（原文未附反序列化代码）；附原文给出的 JSON 片段结构：

```json
"usr2func": [{
    "usr": 1676767203992940432,
    "detailed_name": "bool std::Solution::leafSimilar(std::TreeNode *root1, std::TreeNode *root2)",
    "qual_name_offset": 5,
    "short_name_offset": 20,
    "short_name_size": 11,
    "kind": 6,
    "storage": 0,
    "hover": "",
    "comments": "",
    "spell": "38:8-38:19|59306568996318058|2|514",
    "extent": "38:3-46:4|59306568996318058|2|0",
    "vars": [4479758688836879116, 5761950115933087185, "..."]
}]
```

（`flag is here` 注释所在符号的 `detailed_name` 为 `int b` 这类局部变量声明；flag 由还原出的变量声明名单字母依序拼出。）

## 变体与关联

- 同类「借工具自身序列化/索引接口还原数据」思路：IDE/language server 索引（clangd index、PDB、CDB 等）缓存模型相近，可套用「找反序列化入口 → 导出文本 → 按位置还原」。
- 边界：若 cache 被裁掉 comments 或 ccls 版本不匹配（缓存格式变动），需按对应版本源码重新调用反序列化。

## 检测与防御

- 不要在没有脱敏的源码注释里放 flag/口令；发布或提交索引缓存前清理 comments。
- 题目/复盘侧：cache 文件按二进制留档时说明是否含源码语义（符号+注释可还原大段源码）。
