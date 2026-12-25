---
id: web-generic-ssrf-python2-urllib-local-file-scheme-bypass
title: 'Python2 urllib local_file: 协议绕过 file 前缀黑名单（CVE-2019-9948）：SSRF/LFI 参数下读本地文件与 /proc/self/cwd 路径定位'
type: scenario
domain: web
path: web/generic/ssrf
technique: python2-urllib-local-file-scheme-blacklist-bypass
tags:
- ssrf
- python
- urllib
- cve-2019-9948
- local-file
- protocol-bypass
- lfi
- blacklist-bypass
cve:
- CVE-2019-9948
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1281
  verified_at: '2026-12-15T01:50:10+08:00'
  notes: 已对照原文核对：waf 的 startswith(gopher/file) 前缀黑名单、urllib.urlopen 的 local_file/local-file 别名、local_file:///proc/self/cwd/flag.txt、/root/.history 找路径、无 scheme 纯文件名也可读，均与原文及 CVE-2019-9948 一致；版本区间（<=2.7.16）为 CVE 公开信息，卡内注明。
url: /docs/web/generic/ssrf/web-generic-ssrf-python2-urllib-local-file-scheme-bypass/
draft: false
kb_aliases:
- CVE-2019-9948
- local_file://
- local-file://
- urllib local_file
- Python2 URLopener 本地文件
- file 前缀黑名单绕过
- /proc/self/cwd/flag.txt
---

## 一句话结论

Python 2 的 `urllib.urlopen` 的 URLopener 同时内建 `file:` 与 `local_file:` 两种本地文件 scheme；应用若只对参数做 `startswith("file")`/`startswith("gopher")` 之类的前缀黑名单，用 `local_file:///etc/passwd`（绝对路径）或 `local_file:flag.txt`（相对进程 cwd）即可读任意本地文件（CVE-2019-9948，Python 2.7 ≤ 2.7.16）；无 scheme 的纯文件名也会被当作本地文件读取，`local_file:///proc/self/cwd/flag.txt` 还能不猜绝对路径地读当前目录。

## 原理

- **URLopener 的 scheme 分发**：Python 2 `urllib.urlopen()` 走 `URLopener.open()`，按 URL 冒号前的 scheme 查 handler；除 `file:`（`open_local_file`）外，`local_file:` 也映射到本地文件读取（`open_local_file`）。CVE-2019-9948 即 `urllib` 允许通过 `local_file:` scheme 访问本地文件——该路径绕过了针对 `file:` 的限制检查，因此常被用作 file scheme 黑名单的绕过。
- **为什么黑名单拦不住**：`waf(param)` 只检查 `param.strip().lower()` 的**开头**是否是 `gopher` 或 `file`；`local_file:` 开头是 `local`，不在名单中；`urlopen(param)` 仍按 `local_file` handler 打开本地文件。
- **两种路径写法**：`local_file://` 后接绝对路径（如 `local_file:///app/flag.txt`、`local_file:///etc/passwd`）；`local_file:` 后接相对路径，相对的是 Web 进程的当前工作目录（原文实测 `local_file:flag.txt` 可读），也可用 `/proc/self/cwd/` 拼当前目录（`local_file:///proc/self/cwd/flag.txt`）。
- **纯文件名默认 file**：原文还发现不带任何 scheme 的 `flag.txt` 传入 `urlopen` 也会按本地文件读取，可以完全绕开对 protocol 的检查。
- **路径发现**：flag 路径未知时可先读 `/root/.history` 等历史文件（原文即如此得到 `/app/flag.txt`），或直接读 `/proc/self/cwd/...`。
- **边界**：Python 3 的 urllib 行为不同（无 `local_file` 别名）；2.7.17 起 CVE-2019-9948 被修复；服务端若白名单只放行 `http/https`、或用 requests/httplib 并校验 URL，本手法不成立。

## 触发条件

- Web 应用运行在 Python 2.7（≤ 2.7.16），用 `urllib.urlopen`/`urllib2` 的对应 URLopener 打开用户可控 URL（典型如 SSRF 的 scan 功能）。
- 过滤是前缀黑名单（`startswith('file')`、`startswith('gopher')` 等），没有 scheme 白名单。
- 攻击者可控制该 URL 参数并拿到结果回显（如结果被写入文件再由另一个 action 读回）。

## 利用步骤

1. 审源码确认 `urllib.urlopen(param)` 调用点与过滤逻辑（如 `check.startswith("gopher") or check.startswith("file")`）。
2. 用 `local_file:///etc/passwd` 验证本地文件读取生效。
3. 用 `local_file:///root/.history` 等找 flag 路径（原文由此得到 `/app/flag.txt`）。
4. 用 `local_file:///app/flag.txt` 读 flag；相对路径 `local_file:flag.txt` 或 `local_file:///proc/self/cwd/flag.txt` 可免猜目录。
5. 若参数签名限制了 action 等前置条件，配合其它原语（如长度扩展）凑出可读取结果的请求。

## PoC

```python
# Python 2
import urllib
print urllib.urlopen("local_file:///etc/passwd").read()
print urllib.urlopen("local_file:flag.txt").read()                 # 相对进程 cwd
print urllib.urlopen("local_file:///proc/self/cwd/flag.txt").read()
```

HTTP 示例（参数名按目标接口，如 `param`）：

```text
GET /?param=local_file:///etc/passwd
GET /?param=local_file:///app/flag.txt
```

过滤代码（原文）：

```python
def waf(param):
    check = param.strip().lower()
    if check.startswith("gopher") or check.startswith("file"):
        return True
    else:
        return False
```

## 变体与关联

- 关联：[[web-generic-ssrf-java-url-prefix-protocol-blacklist-bypass-file-read]]（Java `url:file://` 绕过协议黑名单读文件，同为“协议前缀黑名单被别名/构造绕过”）、[[web-generic-ssrf-php-ftp-proxy-crlf-request-smuggling]] 等协议绕过类卡片。
- 变体：其它本地文件读取写法：`local-file:`（原文提到的另一写法，视 Python 版本）、无 scheme 纯文件名、`/proc/self/cwd` 与 `/proc/self/root` 指向路径；`file:` 被完全禁时用别名求绕过。
- 边界：Python 2.7.17+ 已修 CVE-2019-9948；scheme 白名单（仅 http/https）或 `requests` 明确限制协议时无效；结果无回显时需配合 blind 通道。

## 检测与防御

- 修复：升级 Python 2.7.17+ 或迁移 Python 3；不要对用户输入直接 `urlopen`。
- 服务端：对输入 URL 做 scheme 白名单（仅 `http://`/`https://`）并解析后校验 host；用 requests/httpx 明确禁用 file 类协议；不要让 SSRF 参数能指向本地路径。
- 检测：日志/请求参数中出现 `local_file`、`local-file`、`/proc/self/cwd`、`file://` 等模式；`urllib.urlopen` 返回本地文件内容（如 passwd 特征串）可作为异常信号。
