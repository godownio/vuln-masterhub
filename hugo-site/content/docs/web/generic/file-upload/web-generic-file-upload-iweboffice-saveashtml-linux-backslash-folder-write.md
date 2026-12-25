---
id: web-generic-file-upload-iweboffice-saveashtml-linux-backslash-folder-write
title: 金格 iWebOffice OfficeServer.jsp SAVEASHTML 任意文件写入：Linux 下反斜杠当文件名，预创建 \HTML\test\\ 目录后跨目录落 JSP
type: scenario
domain: web
path: web/generic/file-upload
technique: iweboffice-saveashtml-backslash-directory-precreate-write
tags:
- php
- java
- file-upload
- iweboffice
- dbstep
- custom-protocol
- path-traversal
- jsp
- webshell
- linux
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V870
  verified_at: '2026-11-16T18:40:34+08:00'
  notes: 已对照原文与27张图核对：DBSTEP 头64字节/字段解析、SAVEASHTML 的 HTMLNAME/DIRECTORY 拼接、Linux 反斜杠当文件名导致 FileNotFoundException、MakeDirectory 预创建 \HTML\test\ 目录后二次写入、jg_payload.py 两步请求与 1.jsp hello 均已验证。修正 OPTION base64 空格（U0FWRUFTSFRNTA==）与 HTMLNAME 解密值前导斜杠（/../../1.jsp）。未验证点：报文定宽拼接与『实际3个反斜杠』依赖目标环境，confidence medium 已注明。
url: /docs/web/generic/file-upload/web-generic-file-upload-iweboffice-saveashtml-linux-backslash-folder-write/
draft: false
kb_aliases:
- DBSTEP SAVEASHTML
- 金格控件 OfficeServer.jsp
- iWebOffice 任意文件写入
- Linux 反斜杠文件名
- mDirectory 创建反斜杠目录
- MsgFileSave 跨目录
---

## 一句话结论

金格 iWebOffice 的 `OfficeServer.jsp`（DBSTEP V3.0 自定义协议）存在 `SAVEASHTML` 写入功能：`HTMLNAME`/`DIRECTORY` 经 base64 解码后拼进 `mFilePath + "\\HTML\\" + mDirectory + "\\" + mHtmlName` 交给 `MsgFileSave`。在 Linux 上反斜杠是合法文件名字符，代码期望的目录名和最终写入路径因连续反斜杠不一致而报 `FileNotFoundException`；先用 `MakeDirectory` 按同样拼接规则预创建一个带尾部反斜杠的 `\HTML\test\\` 目录，再用调整过反斜杠数量的第二次请求写入，即可跨目录把内容写成 JSP/文本文件。

## 原理

- **DBSTEP 协议**：请求体前 64 字节是配置头，`HeadString.substring(0,15)`→FVersion（`DBSTEP V3.0`），`16:31`→BodySize，`32:47`→ErrorSize，`48:63`→FFileSize；随后按 BodySize 读取 `FMsgText`，字段以 `\n\t` 分隔，值多为 base64（`OPTION=U0FWRUFTSFRNTA==` 即 `SAVEASHTML`，`HTMLNAME`/`DIRECTORY`/`LOCALFILE` 同理）。
- **写入路径**：`OfficeServer.jsp` 中 `mFilePath = request.getSession().getServletContext().getRealPath("")`；`SAVEASHTML` 分支：`mDirectory` 为空时 `mFilePath += "\\HTML"`，否则 `mFilePath += "\\HTML\\" + mDirectory`；接着 `MsgObj.MakeDirectory(mFilePath)` 建目录，`MsgObj.MsgFileSave(mFilePath + "\\" + mHtmlName)` 保存。`mHtmlName`、`mDirectory` 来自请求且 base64 可解出 `../`。
- **Windows 与 Linux 的差异**：`\` 在 Windows 是路径分隔符；在 Linux/macOS 它只是普通字符。`MakeDirectory("…/\\HTML\\test")` 在 Linux 创建的是一个名为 `\HTML\test` 的目录（反斜杠是名字的一部分）；`FileOutputStream` 写入 `…/\\HTML\\test\\\\1.jsp` 时，内核把最后一段中的 `\` 当文件名而非分隔符，父目录 `…/\HTML\test\\`（带两个尾部反斜杠）并不存在，于是抛出 `FileNotFoundException`（原文 Java Demo 复现）。
- **绕过**：`MakeDirectory` 的拼接结果与写入拼接结果相同，只是尾部分隔符个数不同。先在 `mDirectory` 末尾多放一个反斜杠，使 `MakeDirectory` 创建出名字精确为 `\HTML\test\\` 的目录；第二次写入时按拼接规则少放一个反斜杠，使 `MsgFileSave` 的目标恰为该目录下的文件，写入成功。原文实测“实际环境中需要 3 个”。
- **执行**：写入内容 `FFileSize` 段可控，`HTMLNAME` 解出 `/../../1.jsp` 或目标 web 目录名，内容为 JSP 代码即 getshell；原文写 `hello` 并访问到页面回显。

## 触发条件

- 目标暴露金格 iWebOffice `OfficeServer.jsp`（原文路径类似 `/ticket/officeserver.jsp`），未对 DBSTEP 请求做鉴权/WAF 拦截。
- 目标为 Linux（反斜杠语义差异成立）；Web 进程对应用目录可写。
- `HTMLNAME` 可通过 base64 指定跨目录文件名，`mDirectory` 可控以预创建特殊目录名。

## 利用步骤

1. 确认 `POST /ticket/officeserver.jsp` 返回 `DBSTEP V3.0 0 14 0 请使用Post方法`。
2. 构造 `SAVEASHTML` 报文：`OPTION=U0FWRUFTSFRNTA==`（base64 `SAVEASHTML`）、`HTMLNAME=Ly4uLy4uLzEuanNw`（`/../../1.jsp` 的 base64，可按需）、`DIRECTORY=<带反斜杠的目录名 base64>`，BodySize/FileSize 按实际长度填写。
3. 先发“建目录”请求：`mDirectory` 末尾多一个 `\`（原文 3 个反斜杠量级），让 `MakeDirectory` 创建名为 `\HTML\test\\` 的目录，观察返回状态成功。
4. 再发“写文件”请求：`mDirectory` 去掉一个尾部 `\`，`HTMLNAME` 指向目标文件名（含 `../` 跨目录），正文放 JSP/文本内容。
5. 访问写入的 JSP（如 `/ticket/../1.jsp` 或对应应用目录下文件），确认执行/回显。

## PoC

原文自写脚本 `jg_payload.py mkdir` / `jg_payload.py write` 生成 DBSTEP 报文（结构如下）：

```
DBSTEP V3.0   114        0        6        DBSTEP=REJTVEVQ
OPTION=U0FWRUFTSFRNTA==
HTMLNAME=<base64 目标文件名，如 /../../1.jsp>
DIRECTORY=<base64 目录名，建目录与写文件两次反斜杠数量不同>
LOCALFILE=MQ==<文件内容>
```

（头部各段为定宽数字/空白填充；`BodySize` 为 Body 段长度，`FFileSize` 为文件内容长度。）

HTTP 形式：

```http
POST /ticket/officeserver.jsp HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

DBSTEP V3.0 ...（原始二进制/文本报文）
```

建目录成功回显 `STATUS=sa005kh...`（base64 的“保存HTML成功”），写入后访问 `http://target/<应用路径>/1.jsp` 得到 `hello`/JSP 执行结果。

## 变体与关联

- 既有卡 `web-generic-file-upload-iweboffice-dbstep-custom-protocol-waf-bypass` 覆盖同组件 DBSTEP 协议的 `SAVEFILE` + `FILETYPE` base64 路径穿越与 WAF 绕过；本卡是 `SAVEASHTML` 分支 + Linux 反斜杠目录预创建，触发参数（HTMLNAME/DIRECTORY）与利用步骤不同。
- 同类「反斜杠在 Linux 当文件名字符」问题也出现在其他 Java 文件写功能：代码按 Windows 习惯拼 `\`，在 Linux 落盘为带反斜杠的文件/目录名，可配合目录预创建实现跨目录写。
- 若目标为 Windows，则 `\` 是分隔符，`HTMLNAME` 直接 `..\..\` 即可，无需本卡的目录预创建步骤。

## 检测与防御

- 对 `OfficeServer.jsp` 增加鉴权/下线；DBSTEP 报文中的 `HTMLNAME`/`DIRECTORY` 做白名单与 `..`、反斜杠过滤。
- 写入目录固定、不做目录创建；对 web 目录禁止写入 `.jsp` 等可执行扩展名。
- 检测：请求 body 以 `DBSTEP V3.0` 开头、包含 base64 的 `SAVEASHTML`/`SAVEFILE`、`HTMLNAME` 含 `Li4v`（`../`）；目标目录出现名称带反斜杠的异常目录/文件。

## 参考验证要点

- 原文图 03/04：DBSTEP 头 64 字节与 BodySize/ErrorSize/FFileSize 解析源码。
- 原文图 05：`HTMLNAME=Ly4uLy4uLzEuanNw`（`/../../1.jsp`）→ 保存 HTML 图片失败；图 06：`HTMLNAME=MS5qc3A=`（`1.jsp`）、`DIRECTORY=Lw==`（`/`）→ 保存成功。
- 原文图 07：`mFilePath = getServletContext().getRealPath("")`；图 08：404。
- 原文图 09-13：Linux 反斜杠目录创建 Demo（`\HTML\test`、`\HTML\test\\`）与 `FileNotFoundException`/写入成功对比。
- 原文图 14-16：`jg_payload.py mkdir`/`write` 两步请求成功、状态回显与浏览器访问 `1.jsp` 显示 hello。
- 原文未给出组件受影响版本区间；confidence 标 medium（报文拼接细节与“3 个反斜杠”依赖实际环境，卡内按原文描述还原）。
