---
id: web-php-file-inclusion-filter-chain-oracle-file-read
title: PHP filter chain 错误/大小预言机读任意文件：iconv 链逐字节试探内容
type: scenario
domain: web
path: web/php/file-inclusion
technique: php-filter-chain-error-oracle-file-read
tags:
- php
- file-inclusion
- php-filter
- iconv
- oracle
- file-read
- side-channel
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1094
  verified_at: '2026-12-12T22:12:24+08:00'
  notes: 已对照原文全文与图05/06核对：file_copy按路径返回文件大小、PHP头部8.1.31、synacktiv工具大小预言机失败后自动回退时间型并读出/flag均与图文一致；未复现
url: /docs/web/php/file-inclusion/web-php-file-inclusion-filter-chain-oracle-file-read/
draft: false
kb_aliases:
- PHP filter chain oracle
- php_filter_chains_oracle_exploit
- 文件大小预言机读文件
- filter 链逐字节读文件
- iconv 过滤器链预言机
---

## 一句话结论

当 PHP 应用把用户可控的参数拼进 `php://filter` 资源、而响应只暴露文件大小/报错/耗时而不回显内容时，可用 `convert.iconv.*` 过滤器串联出“输出合法性或长度取决于目标文件开头是否等于猜测前缀”的链，把响应差异当 oracle 逐字节读出任意可读文件（如 `/flag`）。

## 原理

- **`php://filter` 可链式组合过滤器**：`php://filter/convert.iconv.X.Y|convert.base64-encode/resource=/flag` 这类写法会按顺序处理目标文件内容。`iconv` 转换对特定编码下的非法字节序列会报错或产生不同长度，这让“内容是否满足某条件”可以被外部观测到。
- **前缀相关错误**：攻击者构造过滤器链，使目标内容在匹配某个猜测前缀时转换成功/失败、或输出长度不同。例如利用多级 iconv 把目标字节当作某种编码，只有当前几个字节等于猜测值时整条链才不报错或被截断到特定长度。
- **二元 oracle 放大**：应用只要通过 `filesize()` 返回大小、错误信息、HTTP 状态或响应耗时暴露上述差异，攻击者就能对“位置 i 的字节是否等于 c”提问。逐位枚举字符集，按已知前缀递推，即可恢复完整文件内容。
- **为什么不需要回显**：传统 `php://filter/base64-encode` 读文件需要应用返回文件内容；本手法把“内容”转化为“过滤器是否成功/输出多长”的布尔信号，因此即使接口只返回 `{"size":42}` 这类元数据也能利用。
- **公开工具已自动化**：`php_filter_chains_oracle_exploit` 会根据目标参数构造过滤器链、逐字节询问 oracle；大小模式失败时会自动回退到时间型攻击。

## 触发条件

- 目标为 PHP，且存在用户可控的路径/过滤器参数最终进入 `php://filter`（文件读取、图片处理、模板包含等功能）。
- 响应暴露可区分的信号：文件大小、报错文本、状态码或稳定可测的耗时；且攻击者可重复请求。
- 目标文件对 PHP 进程可读；字符集/编码链在该 PHP 版本可用（不同版本可用的 iconv 编码集不同）。

## 利用步骤

1. 探测接口：提交不同路径，观察是否返回文件大小/错误/耗时等元数据，确认 oracle 通道。
2. 记录 PHP 版本（如响应头 `X-Powered-By`），选择适配的过滤器链生成方式。
3. 用 `php_filter_chains_oracle_exploit`（或自写脚本）构造“前缀匹配即成功”的 iconv 链，从第一个字节起逐位枚举，按已知前缀递推。
4. 大小/内容模式失败时回退时间型 oracle（工具自动完成），最终得到完整文件内容。

## PoC

```bash
git clone https://github.com/synacktiv/php_filter_chains_oracle_exploit
cd php_filter_chains_oracle_exploit
python3 filters_chain_oracle_exploit.py \
  --target 'http://target/' --file '/flag' --parameter path
# 输出示例：leaked b'flag{...}'
```

```http
POST / HTTP/1.1
Host: target
Content-Type: application/json

{"path":"php://filter/<生成的 iconv 过滤器链>/resource=/flag"}
```

预期：响应的大小/错误差异随猜测前缀变化，脚本逐字节输出 `/flag` 内容。

## 变体与关联

- 变体：oracle 信号可为 `filesize()` 大小、`include` 警告、HTTP 500、处理耗时；工具会自动在大小与时间模式间回退。
- 变体：过滤器链还可用于生成任意前缀内容（如 `<?php ...?>`）写 WebShell，见关联卡。
- 关联：[[web-php-file-inclusion-php-filter-base64-source-read]]（直接 base64 读源码，需内容回显）、[[web-php-file-inclusion-filter-chain-file-write-webshell]]（filter 链写 shell）、[[web-php-getimagesize-sidechannel-file-read]]（报错侧信道读文件）。
- 边界：应用对用户路径做 `realpath`/前缀 allowlist、禁止 `php://` 包装器、不暴露大小/错误/稳定耗时，或目标文件不可读时手法失效。

## 检测与防御

- 检测：请求参数出现 `php://filter`、`convert.iconv`、`convert.base64-encode` 等片段；同一接口大量请求且参数只差一两个字符（逐字节探测特征）；响应大小/耗时随请求规律波动。
- 防御：用户输入进入文件函数前用 allowlist 校验并禁止 `php://` 等包装器；`realpath` 后与基准目录比较；不要向客户端暴露文件大小与原始错误，统一错误页；限制接口速率并 WAF 拦截 `convert.iconv` 链特征。
