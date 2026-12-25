---
id: web-php-file-inclusion-filter-chain-magic-header-mime-bypass
title: 文件读取接口对 tmpfile 做 mime_content_type 图片校验：php://filter 链生成 GIF89a 头包装任意文件，绕过类型检查读 flag
type: scenario
domain: web
path: web/php/file-inclusion
technique: php-filter-chain-magic-header-mime-check-bypass
tags:
- php
- file-inclusion
- filter-chain
- mime
- magic-bytes
- iconv
- file-read
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1142
  verified_at: '2026-12-13T10:07:19+08:00'
  notes: 已对照原文源码、filter chain 请求与响应截图核对；生成器用法与 mime_content_type 绕过路径一致，PHP 8.3.12 属目标环境版本未写入 versions
url: /docs/web/php/file-inclusion/web-php-file-inclusion-filter-chain-magic-header-mime-bypass/
draft: false
kb_aliases:
- php filter chain 伪造文件头
- mime_content_type 绕过
- GIF89a 魔术字节包装
- convert.iconv 生成文件头
- 临时文件类型校验绕过
---

## 一句话结论

当文件下载/读取接口把用户给的 URL 用 `file_get_contents()` 读入、写入 `tmpfile()` 后用 `mime_content_type()` 检查“必须是图片”，再把原始数据回显时，可传入 `php://filter` 链：用 `convert.iconv.*` 过滤器从流中生成 `GIF89a` 魔术字节、末尾接 `resource=/flag` 的真实内容，tmpfile 被 libmagic 识别为 `image/gif`，校验被绕过，回显数据中 `GIF89a` 前缀之后就是 flag。

## 原理

- **`mime_content_type()` 只看内容开头**：它基于 libmagic 的文件特征识别，不依赖扩展名；只要临时文件前几个字节是 `GIF89a`，就会被判定为 `image/gif`，后续内容（flag）不参与类型判定。
- **php://filter 能把“空流”变成任意字节**：`php://filter` 支持链式过滤器，`convert.iconv.*` 系列可在不同编码间来回转换；利用特定编码组合（`CSISO2022KR` 等注入 `\x1b$)C`、再经 base64/UTF-7 提纯）可以从一个空的过滤器流中“构造”出任意前缀字节，这就是 php filter chain 生成器的原理。
- **生成器 `--chain 'GIF89a'` 负责魔术字节**：`php_filter_chain_generator.py --chain 'GIF89a'` 输出一条长过滤器链，运行后得到以 `GIF89a` 开头的数据；把链末尾的资源替换为目标文件（如 `/resource=/flag`），`file_get_contents()` 读到的就是“`GIF89a` + 目标文件内容”。
- **接口的“先落临时文件再检查”放大了问题**：`file_get_contents` 支持任意 wrapper，检查与回显针对的是同一个被包装后的数据流；只要魔术字节在前，原始敏感内容就随回显一起输出。原文响应即 `GIF89a})` + flag。
- **为什么需要额外的 base64 过滤器**：长链在部分编码阶段可能损坏二进制/被长度或字符集截断，原文在 payload 前加了一轮 base64 编码相关过滤器，保证 flag 完整读出。

## 触发条件

- 存在用户可控的 `file_get_contents($url)`（或等价读取），且参数未限制 wrapper/协议。
- 服务端把内容写入临时文件后调用 `mime_content_type()`/`finfo_file()` 做图片类型校验。
- 校验通过后回显/下载原始数据（或至少把数据返回给用户）。
- PHP 启用了 iconv 扩展（filter chain 依赖 `convert.iconv.*`），且目标文件可被进程读取。

## 利用步骤

1. 读源码确认数据流：`$data = file_get_contents($_GET['file'])` → `tmpfile()` 写入 → `mime_content_type(tmp)` → 不是图片则退出，否则 `echo $data`。
2. 用 `php_filter_chain_generator.py --chain 'GIF89a'` 生成前缀链，得到形如 `php://filter/convert.iconv.../resource=php://temp` 的 payload。
3. 把末尾资源替换为要读的文件（如 `/resource=/flag`），保持链主体不变；如链过长导致读取不全，按原文在链中/前部加入 base64 编解码过滤器。
4. 对整条 payload 做 URL 编码后作为 `file` 参数提交（GET/POST 均可，取决于接口）。
5. 在响应中找到 `GIF89a` 魔术字节之后的内容，即为目标文件原文；若接口以附件下载返回，保存后直接查看。

## PoC

```bash
# 1) 生成伪造 GIF89a 文件头的过滤器链
python3 php_filter_chain_generator.py --chain 'GIF89a'
# 输出示例（截断）：
# php://filter/convert.iconv.UTF8.CSISO2022KR|convert.base64-encode|...|convert.base64-encode/resource=php://temp

# 2) 把 resource 换成目标文件后提交（链太长时脚本内拼接并 urlencode）
curl 'http://target/download.php?file=php%3a%2f%2ffilter%2fconvert.iconv.UTF8.CSISO2022KR%7c...%7cresource%3d%2fflag'
```

```text
响应（示意）：
GIF89a})<flag 内容>
```

说明：链主体省略，需用生成器实际生成；原文在 PHP 8.3.12/Apache 目标上以该方式通过 mime 检查并回显 flag（img/02）。未在本环境复跑。

## 变体与关联

- 同技术不同落点：filter chain 无文件 RCE（[[web-php-file-inclusion-filter-chain-fileless-rce]]）、filter chain 错误/大小预言机读文件（[[web-php-file-inclusion-filter-chain-oracle-file-read]]）、CP037 编码绕过关键字（[[web-php-file-inclusion-filter-chain-cp037-double-urlencode]]）；本卡把 filter chain 用作“伪造文件头过类型校验”，目标是把任意文件内容塞进白名单类型。
- 上传场景的同类魔术字节绕过：`GIF89a` 图片马 + LFI 包含执行（[[web-php-file-inclusion-upload-jpg-script-tag-lfi]]）；区别是本卡不落盘恶意文件，只读取目标文件。
- 若接口直接检查原始文件而非包装后的临时文件，filter chain 前缀不影响校验对象，需换其它思路。
- 生成器也可生成 `<?php ...` 等任意内容用于包含执行；本卡只取文件头生成能力。

## 检测与防御

- 不要允许用户控制 `file_get_contents()` 的目标（wrapper/远程 URL/`php://filter`）；改用服务端生成的固定路径或 ID 映射。
- `mime_content_type()` 是内容提示而非安全边界：filter chain 可伪造魔术字节，不能作为“只读图片”的授权依据；应使用 allowlist 路径 + realpath 校验 + 业务层权限。
- 禁用不必要的 `convert.iconv.*` 编码过滤器（`disable_filters` 不直接支持，可在应用层拒绝含 `php://filter` 的输入）。
- 审计 `tmpfile()+mime_content_type()+回显数据` 的组合；把回显改为仅返回经过业务白名单处理的字段。
