---
id: web-generic-file-inclusion-static-server-suffix-whitelist-snprintf-truncation
title: 自实现静态服务器 ends_with 白名单校验 + snprintf("public/%s", 1024) 定长拼接：构造超长 /../ 路径让截断吃掉白名单后缀，fopen 实际穿越 public/ 读文件
type: scenario
domain: web
path: web/generic/file-inclusion
technique: static-server-suffix-whitelist-snprintf-truncation-traversal
tags:
- web
- file-inclusion
- path-traversal
- c
- snprintf
- suffix-check
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:46:27+08:00'
  notes: 已对照原文与图片核对；handle_client sscanf GET /%s(图13)、read_file ends_with白名单+snprintf public/%s 1024(图14/16)、超长payload截断读flag(图15/17)均一致；1016vs原文1017的口径说明成立；无比赛名/source/版本声明；dedup与hash截断/ctf-httpd卡均非同一手法
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-static-server-suffix-whitelist-snprintf-truncation/
draft: false
kb_aliases:
- snprintf 截断绕过
- ends_with 后缀校验绕过
- 路径截断目录穿越
- public/ 拼接穿越
- 1024 定长截断
- 校验与使用不一致
---

## 一句话结论

自实现的 C 静态文件服务器先把 `GET /%s` 读进 `requested_filename`，用 `ends_with` 白名单（`.html/.png/.css...`）校验原始文件名，再用 `snprintf(real_path, 1024, "public/%s", filename)` 拼接后 `fopen`；由于校验的是未截断字符串、打开的是被截断到 1023 字节的路径，构造总长超过 1024 的 `/../` 路径使白名单后缀恰好落在截断点之后，`ends_with` 通过而 `fopen` 实际拿到的是去掉后缀、穿越出 `public/` 的目标文件路径。

## 原理

- **校验与使用不一致（check-then-truncate）**：`ends_with(filename, ...)` 判断的是完整的 `requested_filename`；随后 `snprintf(real_path, 1024, "public/%s", filename)` 最多写入 1023 字符 + NUL，文件名超过 `1023 - len("public/") = 1016` 字节时尾部被静默截断。攻击者让"白名单后缀"位于第 1024 字节之后，校验看得到、拼接进 `real_path` 时却被整个切掉。
- **路径长度对齐**：设截断后保留的 `real_path` 恰为 `"public/" + 穿越路径`（穿越路径长度 1016 字节），穿越路径由大量 `"../"` 组成并最终指向目标文件（如 `flag.txt`）。多出来的 `../` 越过文件系统根后会被规范化为根，不影响结果。
- **目录穿越成立**：`real_path` 形如 `public/../../../...../flag.txt`，`fopen` 按正常路径解析时 `public/` 先被 `../` 抵消，再逐级上溯到根，读到 `public/` 之外的文件；服务器未做 `realpath` 归一化与根目录前缀校验。
- **长度计算**：`snprintf` 的 size 为 1024 → 最多 1023 个有效字符；`"public/"` 占 7 字节，因此能保留的文件名部分为 1016 字节（原文按 1024 缓冲、减 7 计约 1017，含 NUL 的口径差异）。文件名总长要满足 `7 + len(filename) > 1023`，且 `len(穿越路径) = 1016`，后缀长度任取白名单中的一项。
- **为什么请求能过缓冲区**：`requested_filename` 本身也是 1024 级缓冲，payload 需控制在 1023 字节以内（本例 1016 + 后缀 ≤ 1021），因此 `sscanf` 不溢出，只在 `real_path` 的拼接处触发截断。

## 触发条件

- 自实现（C/Go 等）静态文件服务，用字符串拼接出 `public/` 或类似前缀下的真实路径。
- 存在后缀白名单校验，且校验对象与最终 `fopen` 使用的字符串不是同一个截断后结果。
- 拼接使用定长缓冲区（如 `snprintf(real_path, 1024, ...)`），超长输入被静默截断。
- 目标文件位于 `public/` 之外且进程有读权限（如部署目录下的 `flag.txt`、源码、配置文件）。

## 利用步骤

1. 确认校验逻辑：`ends_with` 白名单包含哪些后缀（如 `.html/.png/.css/.js`），以及拼接缓冲大小（如 1024）。
2. 构造文件名：`("../" * k) + "/" * m + "flag.txt"`，调整 k、m 使这段穿越路径长度恰为 1016 字节，末尾接一个白名单后缀（如 `.html`）。
3. 发送 `GET /<payload>`：`sscanf("GET /%s")` 得到不含首个 `/` 的 payload，`ends_with` 因 `.html` 通过。
4. `snprintf("public/%s")` 截断掉 `.html`，`fopen` 打开 `public/` 上溯后的 `flag.txt`，响应体返回文件内容（本例响应里夹带 flag 与后续 500 错误页）。

## PoC

```python
suffix = ".html"           # 必须在服务端白名单内
unit = "../"
k, pad = 335, 3            # 335*3 = 1005, + 3 + len("flag.txt")=8 -> 1016
target = unit * k + "/" * pad + "flag.txt"
assert len(target) == 1016
filename = target + suffix            # 1021 <= 1023，能放进入参缓冲
assert 7 + len(filename) > 1023       # 拼接后必然截断
path = "/" + filename                 # sscanf "GET /%s" 只取第一个 '/' 之后
print(path)
# 服务器端：ends_with(filename, ".html") 为真；
# snprintf(real_path, 1024, "public/%s", filename) 保留 "public/" + target（1023 字节），
# ".html" 被截掉，fopen 实际打开 public/../.../flag.txt
```

## 变体与关联

- 后缀逻辑反转（黑名单 `..`/`/`）时可用 URL 编码、双重编码、`....//` 等绕过，见 [[web-generic-file-inclusion-aspnet-mixed-slash-dotdot-waf-bypass-webconfig-read]] 等同类穿越卡。
- 同样是"校验串与使用串不一致"、但截断手段是 `#` 片段与 `rawurldecode` 的 PHP 案例见 [[web-php-file-inclusion-fileguard-check-use-mismatch-hash-truncation]]。
- 自实现 HTTP 服务不做 `realpath` 归一化的直接 `..` 穿越见 [[web-generic-file-inclusion-ctf-httpd-request-path-dotdot-flag-read]]；本卡是其"加了后缀白名单"后的截断绕过变体。
- 截断字段换成用户 ID、备份文件名等同样成立：凡是"先校验后 `snprintf` 拼接"的代码都可能出现校验串与使用串不一致。
- 若服务端会 `realpath` 归一化但未校验前缀，穿越仍然成立；若校验前缀，则需要符号链接或其它原语配合。
- 关联：路径归一化/编码类穿越见 [[web-generic-file-inclusion-anythingllm-normalizepath-space-traversal]]、[[web-generic-file-inclusion-apache-cve-2021-41773-normalize-bypass]]。

## 检测与防御

- 代码侧：对最终路径做 `realpath()` 后校验必须位于基目录前缀内；用固定大小的安全拼接（检查返回值、拒绝截断）而不是静默 `snprintf`；白名单后缀用最终路径判断。
- 架构侧：静态文件交给成熟服务器（nginx `root`/`alias` 已做归一化）；应用进程以最小权限运行，flag 等敏感文件不放在可读目录。
- 检测：请求路径中出现大量 `../` 或 `%2e%2e`、长度接近/超过缓冲区大小、以白名单后缀结尾但归一化后指向其它文件；日志中 `404` 与超长路径组合。
