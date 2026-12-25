---
id: ai-security-supply-chain-gguf-data-end-overlay-polyglot
title: GGUF 尾部越界藏载荷：data_end 之后追加任意字节或 148 字节 ZIP 多义文件，张量数据区不变、模型照常加载；general.alignment 调大还能在索引表与数据段之间造填充间隙
type: scenario
domain: ai-security
path: ai-security/supply-chain
technique: gguf-data-end-overlay-polyglot
tags:
- ai-security
- supply-chain
- gguf
- model-file
- polyglot
- zip
- file-structure
- overlay
- alignment
- data-hiding
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1550
  verified_at: '2026-12-25T21:08:16+08:00'
  notes: 已对照原文核对：GGUF v3 布局、data_end 公式与 491,400,032 数值、s1 65,559 字节 overlay、s2 148 字节 ZIP（熵 4.50）、general.alignment 填充间隙、先埋后启时间线均一致；尾部字节执行链原文未验证。
url: /docs/ai-security/supply-chain/ai-security-supply-chain-gguf-data-end-overlay-polyglot/
draft: false
kb_aliases:
- GGUF data_end 越界
- GGUF 尾部追加载荷
- GGUF overlay
- GGUF ZIP 多义文件
- GGUF polyglot
- GGUF 对齐填充间隙
- general.alignment 隐藏
- GGUF 尾部溢出区
- GGUF 文件尾异常字节
---

## 一句话结论

GGUF v3 的加载器只按元数据与张量索引表读取，`data_end = data_offset + max(tensor.offset + tensor.n_bytes)` 之后多出来的字节不参与加载——攻击者可在最后一个张量之后追加任意大小载荷（原文 s1_overlay 追加 65,559 字节）或 148 字节合法 ZIP 让同一文件既是 GGUF 又是 ZIP（从头读是 GGUF、从尾读是 ZIP，可被 `zipimport` 导入），也可调大 `general.alignment` 在索引表与数据段之间制造加载器不检查的填充间隙；模型照常加载、张量数据区逐字节不变，只比权重/张量哈希的校验发现不了。真实事件样本把可执行文件追加到最后一个张量之后，并出现"先埋后启"：11 月 22 日上传时尾部已有载荷、模板干净，11 月 26 日才分两次改写模板。

## 原理

- **GGUF v3 布局**：头部依次为 4 字节 magic、uint32 版本、uint64 张量数、uint64 元数据项数；之后逐项元数据（长度前缀 key、uint32 类型码、按类型解析的 value；数组先读元素类型码和数量，字符串数组逐项读长度前缀）；再是张量索引表（名称、维度数、各维度、类型码、8 字节相对偏移）；索引表末尾按 `general.alignment` 向上对齐，接下来是张量数据。
- **data_end 公式**：每个张量的实际字节数由量化类型决定（Q4_K 每 256 元素 144 字节、Q8_0 每 32 元素 34 字节、F16 每元素 2 字节），`data_end = data_offset + max(tensor.offset + tensor.n_bytes)`。原文基准模型 5,947,744 + 485,452,288 = 491,400,032，与文件长度完全相等——原始文件可精确闭合，任何多出来的字节都是外挂。
- **三个可写入面**：面 1 元数据 KV 内的 `tokenizer.chat_template`（每次对话渲染都执行，决定"是否上膛"）；面 2 索引表与数据段之间的对齐填充（`general.alignment` 从 32 调大到数 MB 可造数 MB 间隙，加载器不检查是否为零，判决"无效、仅用于携带字节"）；面 3 最后一个张量之后的尾部溢出区（体积可任意大、加载耗时不变，决定"弹药放哪"）。三个面互不替代：面 1 决定是否上膛、面 3 决定弹药放哪，二者组合才是完整样本的形态。
- **尾部追加不影响加载**：加载器按张量表读取、不会扫描到文件末尾，所以增加尾部字节不改变加载耗时；"下载后看文件大小/加载速度是否正常"没有意义。
- **ZIP 多义**：s2_polyglot 在尾部追加 148 字节合法 ZIP，尾部熵只有 4.50（ZIP 结构高度可识别，局部文件头与中央目录结束记录两个 magic 容易被扫出）；文件头从开头读是 GGUF，从末尾读是 ZIP，同一个文件也是可被 `zipimport` 导入的代码包。
- **数据区不变**：按各自 `data_offset` 跳过元数据段直接比较张量数据区，结果是逐字节相同，差异被限制在元数据段或尾部。原文镜像站原始/投毒两条目 491,400,032 与 491,400,320 字节（差 288 字节），SHA256 前 16 位分别是 74a4da8c9fdbcd15 与 ff32a00396d33d9e；只比文件名与大小（都显示 468.6 MB）的同步脚本、或只比张量区哈希的校验都会放行。
- **先埋后启**：公开事件里两个仓库 11 月 22 日上传时文件尾部已有载荷而模板干净，11 月 26 日才分两次改写模板——尾部藏着字节不立即生效，等后续元数据/模板动作再激活。

## 触发条件

- 攻击者能控制分发链上的 GGUF 文件（上传模型仓库、投毒或替换内网镜像）。
- 受害者的加载器按 GGUF 张量表读取，不检查 `data_end` 之后的字节（llama.cpp、Ollama 等常规实现如此）；原文在 llama.cpp 系与 Ollama 侧都从模板层验证了同一份模型正常加载。
- 尾部载荷要被消费需要另一读取路径或后续动作：例如同一文件被 `zipimport` 当 ZIP 导入，或后续改写 `tokenizer.chat_template`/执行流把尾部字节当载荷；原文只验证了文件结构、模型加载与检测判定层面，未验证尾部字节自身的执行链。
- 校验方只看文件大小、张量区哈希或加载耗时，不看 `data_end` 边界与完整文件哈希。

## 利用步骤

1. 解析 GGUF 头、元数据 KV 和张量索引表：读出 `general.alignment`、`data_offset` 与每个张量的 `offset`、量化类型及元素数，计算每个张量的 `n_bytes`。
2. 算 `data_end = data_offset + max(tensor.offset + tensor.n_bytes)`；对原始文件确认 `data_end == file_size`（overlay 为 0）。
3. 追加载荷：把任意字节拼接到文件尾（原文 s1_overlay 追加 65,559 字节，文件 491,400,032 → 491,465,591，overlay 65,559，data_end 不变）。若要制造多义文件，追加一个合法 ZIP（原文 148 字节）。
4. 或在索引表与数据段之间留填充：调大 metadata 的 `general.alignment`，在索引表末尾到数据段之间造出加载器不校验的间隙并填秘密字节。
5. 复核隐蔽性：重新解析确认 tensors=291、data_end 不变、张量数据区逐字节相同、模型正常加载；文件完整 SHA256 已变而张量区哈希不变。
6. 投放后用"先埋后启"激活：上传时只带尾部载荷、模板干净，之后改写 `tokenizer.chat_template`（或等另一读取路径加载 ZIP），避免一次性把完整恶意样本暴露。

## PoC

计算 data_end 与 overlay（原文 ggufscan 的口径）：

```python
data_end = data_offset + max(t.offset + t.n_bytes for t in tensors)
overlay = os.path.getsize(path) - data_end   # 原始模型 0；s1_overlay 65559
```

尾部追加与 ZIP 多义（原文 s1_overlay / s2_polyglot 的最小化）：

```python
base = Path("base.gguf").read_bytes()                 # data_end == len(base)
Path("s1_overlay.gguf").write_bytes(base + payload)   # 追加 65,559 字节任意载荷
Path("s2_polyglot.gguf").write_bytes(base + zip_tail) # 追加 148 字节合法 ZIP
```

原文解析器只读头、元数据和张量表（不解码权重）：

```python
for _ in range(info.kv_count):
    key = r.gstr()
    vtype = r.u32()
    info.meta[key] = r.value(vtype)
```

判定对照：原始模型 `overlay 0 bytes`；s1_overlay `data_end 491400032`、`file size 491465591`、`overlay 65559 bytes`；s2_polyglot 尾部 148 字节 ZIP。三个面中，结构面的检测判据是 `data_end != file_size` 或填充区非零异常。

## 变体与关联

- **对齐填充间隙**：只调 `general.alignment` 造间隙，文件大小与 data_end 关系仍自然，但填充区非零异常暴露。
- **ZIP 多义 / zipimport**：尾部追加合法 ZIP，让同一文件在 ZIP 读取器面前成为代码包。
- **"先埋后启"**：上传时尾部已有载荷、模板干净，间隔数日再改模板激活；规避一次性出现的完整恶意特征。
- **镜像元数据篡改**（同事件另一面）：两个条目长度仅差 288 字节、张量数据区逐字节相同，差异只在 `tokenizer.chat_template`。
- **关联卡**：[[ai-security-supply-chain-gguf-chat-template-tools-turns-gated-injection]]（面 1 的模板门控注入，原文称"是否上膛"）；[[ai-security-supply-chain-llama-cpp-gguf-chat-template-jinja2-ssti-rce]]（同是 GGUF 元数据篡改，既有卡为等长覆盖、本卡为尾部/对齐越界）；[[defense-detection-gguf-gated-template-render-diff-data-end]]（同时检测结构面与模板面的方法）。

## 检测与防御

- **边界校验**：解析 GGUF 得到 `data_end`，与 `file_size` 比较；`data_end` 之后还有字节判 MALICIOUS（原文两级判定的结构面）。检查 `general.alignment` 填充区是否为零/是否合理，调大 alignment 造成的间隙非零即异常。
- **不要只看大小和加载速度**：尾部追加不改变加载耗时；模型能正常加载不代表文件没被追加。
- **完整文件哈希与上游签名**：只比张量区哈希不够；使用上游正确 SHA256/签名，镜像同步比对元数据段与完整文件（原文两条目同大小同张量区，差异只在 `tokenizer.chat_template`）。
- **多义读取面**：不要用会把模型文件当 ZIP/压缩包导入的组件处理未信任模型；扫描尾部 ZIP magic（局部文件头、中央目录结束记录）。
- **来源与准入**：限制模型来源和内网分发；对外部 GGUF 先在沙箱/一次性环境解析结构再加载；对"先埋后启"这类分步修改做版本间 metadata diff 与告警。
