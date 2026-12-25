---
id: ctf-forensics-docx-hidden-text-run-des-key-iv
title: OOXML 隐藏文字藏 DES 密钥：docx 解压后在 word/document.xml 的白色字体与 w:vanish run 中读出 key/iv，解密同包加密附件
type: scenario
domain: ctf
path: ctf/forensics
technique: docx-hidden-text-run-key-iv-des-decrypt
tags:
- ctf
- forensics
- docx
- office
- ooxml
- stego
- des
- hidden-text
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1101
  verified_at: '2026-12-13T01:32:52+08:00'
  notes: 已对照原文全文与25张图核对：word/document.xml 白色字体 run 的 key:security 与 w:vanish run 的 iv:ishidden、Bandizip 包内 flag.txt 64字节、CyberChef DES-CBC PKCS5 key=security iv=ishidden 解密链均与原文截图一致；与 customXml 注释卡为不同隐藏载体与解密链，related 非重复；标题别名正文无比赛名称与出处字段；原文未给受影响版本，未设 affected_versions
url: /docs/ctf/forensics/ctf-forensics-docx-hidden-text-run-des-key-iv/
draft: false
kb_aliases:
- docx 隐藏文字藏密钥
- w:vanish 隐藏文字
- 白色字体藏 key/iv
- Office XML 隐写
- document.xml 提取密钥
---

## 一句话结论

docx 实质是 zip；当文档正文平平无奇、包内却附带一个 `flag.txt` 之类的加密附件时，把后缀改成 `.zip` 解压并检查 `word/document.xml`：被设成白色字体（`<w:color w:val="FFFFFF"/>`）或隐藏文字（`<w:vanish/>`）的 run 文本在 Word 界面里看不见，却完整保留在 XML 中；读出其中藏的 `key:security`、`iv:ishidden`，再对同包密文做 Base64 解码 + DES-CBC 解密即得 flag。

## 原理

- **OOXML 是 zip 容器**：`.docx/.pptx/.xlsx` 由 `[Content_Types].xml`、`word/document.xml`、`customXml/`、`docProps/` 等部件打包而成，把后缀改成 `.zip` 即可解压查看全部部件。
- **显示层隐藏不等于数据删除**：白色字体（与背景同色）和 `w:vanish`（Word 的“隐藏文字”格式）只影响渲染层——文字要么不可见、要么被折叠不打印，但对应的 `<w:r>`（run）与其 `<w:t>` 文本原样保存在 `word/document.xml` 里，任何解压查看 XML 的人都能读到。
- **密钥与密文放在同一分发物**：本例 zip 内除标准 OOXML 部件外还有 `flag.txt`（64 字节 Base64 文本），而文档 XML 的隐藏 run 中写着 `key:security`、`iv:ishidden`。对称加密的 key（DES 为 8 字节）与 IV 就藏在同一文件里，加密附件对拿到文档的人不构成保护。
- **解密流程**：`flag.txt` 内容是 Base64（64 字符 → 48 字节，正好 3 个 DES 块），先 Base64 解码再 DES-CBC/PKCS5 解密，key=`security`、iv=`ishidden`（均按 UTF-8 取 8 字节），得到 `flag{...}`。
- **为什么容易漏**：直接打开 Word 只看正文看不到隐藏 run；对整个 docx 用 `strings` 又因 deflate 压缩通常搜不到明文；必须解压后逐个 XML 部件检查格式属性。

## 触发条件

- 拿到 docx/pptx/xlsx 等 OOXML 文档，正文没有明显异常，但文件大小与内容不匹配，或题目/场景提示“文档里给了 key/iv”“附件被加密”。
- 解压后包内存在与正文无关的额外文件（密文、flag.txt、压缩包等）。
- 密钥/IV 以格式属性形式藏在文档部件中：白色字体、`w:vanish` 隐藏文字、批注、页眉页脚、`docProps` 元数据等。

## 利用步骤

1. 复制文档为 `.zip` 后缀并解压（或直接用解压工具/Bandizip 打开查看部件列表）。
2. 打开 `word/document.xml`（必要时连同 `_rels/`、`docProps/`、`customXml/`），搜索 `w:vanish`、`w:val="FFFFFF"`、`key:`、`iv:` 等特征。
3. 提取隐藏 run 的 `<w:t>` 文本，还原出 key 与 iv（注意去空格、按提示拼接）。
4. 读取同包密文文件；若是 Base64 文本先 Base64 解码。
5. 用提取的 key/iv 按对应算法解密（本例 DES-CBC + PKCS5 padding）；得到 flag 或下一层线索。

## PoC

```bash
unzip -o 合规文档.docx.zip -d docx
grep -oE '<w:t>[^<]+</w:t>' docx/word/document.xml
# 在输出中定位 w:vanish / 白色字体 run 的文本：key:security、iv:ishidden
```

```python
from base64 import b64decode
from Crypto.Cipher import DES

ct = b64decode(open('docx/flag.txt', 'rb').read())
pt = DES.new(b'security', DES.MODE_CBC, b'ishidden').decrypt(ct)
print(pt)   # b'flag{...}\x05...'，去除 PKCS5 padding 即为 flag
```

## 变体与关联

- 同包不同隐藏位置：[[ctf-forensics-docx-customxml-base64-comment]]（`customXml/item1.xml` XML 注释 Base64）、[[ctf-misc-broken-docx-zip-mtime-thumbnail-stego]]（docx zip 结构、mtime 与缩略图隐写）；本篇是正文 run 的“隐藏文字/白色字体”位置。
- 其他 OOXML 常查项：批注、页眉页脚、`docProps/core.xml` 元数据、xlsx 隐藏工作表与单元格白色字体。
- 编码/算法变体：密文可能是 hex 或原始字节而非 Base64；密钥长度按算法（DES 8 字节，AES 16/24/32 字节，IV 等于块长 8/16 字节），解密后再按提示处理 padding 与文件头（如解出图片/压缩包再进下一层）。
- 关联思维：凡“文档 + 加密附件”组合，优先把文档当 zip 解包找同包线索，而不是只做密码爆破。

## 检测与防御

- **排查**：收到可疑文档时解压检查 XML 中的 `w:vanish`、白色/极小字号字体、批注与元数据；关注与正文无关的嵌入文件和隐藏 run。
- **企业侧**：DLP/邮件网关对带嵌入文件、隐藏文字、异常字体颜色的 Office 文档告警；密钥与密文不应放在同一分发物中（本例即因同包泄露而失效）。
- **设计侧（出题/方案）**：若需要加密附件，密钥应通过独立信道分发，不要用显示层隐藏属性承载；加密用途选 AEAD（带完整性）而非裸 DES-CBC。
