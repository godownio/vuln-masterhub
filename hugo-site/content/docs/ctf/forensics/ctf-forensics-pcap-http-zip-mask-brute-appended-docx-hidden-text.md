---
id: ctf-forensics-pcap-http-zip-mask-brute-appended-docx-hidden-text
title: HTTP 流量导出 zip → 已知前缀掩码爆破口令 → JPEG 尾部追加 docx(zip) → foremost 分离 → 伪加密修复 → Word 隐藏文字
type: scenario
domain: ctf
path: ctf/forensics
technique: pcap-http-zip-mask-brute-appended-docx-hidden-text
tags:
- ctf
- forensics
- pcap
- http-export
- zip
- mask-attack
- jpeg
- docx
- hidden-text
- pseudo-encryption
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T12:44:05+08:00'
  notes: 已对照原文与 Wireshark/WinHex/foremost/Word 截图核对：http 过滤见 200 OK (PNG) 与 GET /dec.zip (application/zip)、掩码 aaaaa######## 起始 xxxxx00000000、解出 jpg 尾部 50 4B 03 04 含 1.docx、伪加密 09 00 清 bit0、Word 隐藏文字，均与原文一致；无比赛名/题目名/URL/来源。
url: /docs/ctf/forensics/ctf-forensics-pcap-http-zip-mask-brute-appended-docx-hidden-text/
draft: false
kb_aliases:
- 掩码爆破 zip 密码
- 图片尾部追加 docx
- foremost 分离 zip
- docx 隐藏文字显示
- HTTP 导出压缩包
---

## 一句话结论

从 pcap 过滤 HTTP 导出压缩包（内含已打码的密码提示）；按“已知 5 位字母前缀 + 8 位数字”的掩码模板用 Ziperello 爆出 zip 口令，解压得 jpg；WinHex 发现 JPEG 尾部追加了 ZIP（docx），foremost 分离出 zip、改伪加密标志位解出 docx；Word 打开并勾选“显示隐藏文字”看到 flag。

## 原理

- pcap 的 HTTP 响应里回传了文件：Wireshark `http` 过滤可见 `200 OK (PNG)` 与 `/dec.zip (application/zip)`；用 文件 → 导出对象 → HTTP 或对响应右键“导出分组字节流”即得 zip。
- 口令提示只露前 5 位、后 8 位用 `*` 打码（形如 `xxxxx********`）：等价于已知部分明文的掩码攻击。Ziperello 的“基于模板的搜索”以掩码模板（小写字母槽 `a` + 数字槽 `#`）加起始值跑搜索；固定已知 5 位前缀后仅剩 10^8 量级，很快出结果。
- 解压得 jpg；WinHex 在 JPEG 结束（`FF D9`）之后看到 `50 4B 03 04`——JPEG 尾部追加了 ZIP（docx 本身也是 ZIP）。`foremost` 按文件头可把尾部 ZIP 分离出来。
- 该 zip 是伪加密：local header 的 general purpose bit flag（偏移 6）bit0 置位（常见 `09 00` / `01 00`）但数据未真正加密；WinHex 把 bit0 清零（`09 00` → `00 00`）后无需密码即可解压。
- docx 正文看似空白：flag 以“隐藏文字”格式存在，Word 选项 → 显示 → 勾选“隐藏文字”（始终在屏幕上显示这些格式标记）后可见。

## 触发条件

- 给出 pcap，HTTP 响应中含下载文件；
- 压缩包密码提示含部分明文/可猜结构，可做掩码爆破；
- 载体图片尾部追加归档；内层 zip 为伪加密；docx 有隐藏文字。

## 利用步骤

1. Wireshark 打开 pcap，过滤 `http`，对 `200 OK (application/zip)` 的响应右键 → 导出分组字节流（或 文件 → 导出对象 → HTTP）得到 zip。
2. 解压得提示文本，口令被部分打码（如 `xxxxx********`），确认模板（5 字母 + 8 数字）与起始值。
3. Ziperello → 基于模板的搜索（掩码爆破）：填模板与起始口令，跑出密码。
4. 用密码解压得到 jpg；WinHex 搜 `50 4B 03 04` 确认 JPEG 尾部有 ZIP；`foremost jpg` 分离。
5. WinHex 打开分离出的 zip，清 local header 的 general purpose flag bit0；解压得 docx。
6. Word 打开 docx → 选项 → 显示 → 勾选“隐藏文字”，显出 flag。

## PoC

```
# 1) Wireshark: http 过滤 → 响应 200 application/zip → 导出分组字节流 → dec.zip
# 2) 掩码爆破（Ziperello 模板 aaaaa########，起始 xxxxx00000000）得到密码
unzip -P <password> inner.zip        # → pic.jpg
foremost pic.jpg                     # → 尾部 zip
python - <<'PY'                      # 清伪加密位（local header 偏移 6 的 bit0）
b=bytearray(open('carved.zip','rb').read()); b[6]&=0xfe; open('fixed.zip','wb').write(b)
PY
unzip fixed.zip                      # → doc.docx；Word 勾选“隐藏文字”查看
```

## 变体与关联

- 同链部分环节：图片尾追加 ZIP + foremost + 伪加密见 `ctf-misc-image-appended-zip-pseudo-encryption-nested-pcz`；DOCX 隐藏文字链见 `ctf-forensics-docx-hidden-text-run-des-key-iv`。
- 掩码爆破：已知部分明文口令（前缀/日期/单词）时用 hashcat `-a 3`、john mask、ARCHPR、Ziperello。
- 伪加密：ZIP general purpose bit flag bit0（偏移 6 的 bit0，常见 `09 00` → `00 00`）；必要时同步改中央目录的标志保持一致。

## 检测与防御

- 检测：pcap 中 HTTP 大文件下载；导出文件与扩展名不符（JPEG 里有 PK 头）。
- 防御：不要把敏感文件走明文 HTTP；压缩包用强密码（非“前缀+数字”结构）并真加密（AES）；不要用隐藏文字当保密手段。
