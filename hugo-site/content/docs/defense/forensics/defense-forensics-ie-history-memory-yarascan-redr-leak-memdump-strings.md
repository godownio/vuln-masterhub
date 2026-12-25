---
id: defense-forensics-ie-history-memory-yarascan-redr-leak-memdump-strings
title: iehistory 插件取不到时从内存提取 IE 浏览历史：yarascan 用 /(URL|REDR|LEAK)/ 正则扫 iexplore 进程，或 memdump 后 strings | grep http:// 去重
type: scenario
domain: defense
path: defense/forensics
technique: ie-history-memory-yarascan-redr-leak-memdump-strings
tags:
- forensics
- memory
- volatility
- iehistory
- yarascan
- memdump
- strings
- browser-history
- windows
- ie
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:43:49+08:00'
  notes: 已对照原文全文与关键图（13/14 yarascan -Y "/(URL|REDR|LEAK)/" 命中 iexplore pid 1904、16 strings 输出）核对：iehistory 插件可能取不到、yarascan 正则扫 iexplore 进程、memdump 后 strings | grep -i http:// | sort | uniq -u、pid 1904,220,3276,3676 均与原文一致；内网 IP 已匿名化为 <内网地址>/192.168.x.x 占位；dedup 候选（iehistory 插件路线）非同链，触发条件与 PoC 不同。未本地复跑。
url: /docs/defense/forensics/defense-forensics-ie-history-memory-yarascan-redr-leak-memdump-strings/
draft: false
kb_aliases:
- IE 历史 内存 yarascan
- URL REDR LEAK 标记
- iehistory 失效兜底
- memdump strings 提取 URL
- iexplore 进程内存 历史记录
---

## 一句话结论

Volatility 的 `iehistory` 插件解析 IE 在内存中的 index.dat 缓存，但原文实测有时会出 bug、取不到记录；此时可以：(1) 先 `pslist | grep iexplore` 拿 IE 进程 PID，再用 `yarascan -Y "/(URL|REDR|LEAK)/" -p <pids>` 以 YARA 正则扫这些进程内存，命中记录里带 `URL`、`Visited: <用户>@http://...` 等访问信息；(2) 或 `memdump -p <pids> -D dump` 导出进程内存，再 `strings dump/<pid>.dmp | grep -i http:// | sort | uniq -u` 筛出访问过的地址（原文借此看到内网 http 地址）。

## 原理

- **WinINet 缓存驻留内存**：IE/资源管理器的浏览历史保存在 index.dat（WinINet URL 缓存）；进程运行期间这些记录被映射/缓存在 iexplore 进程内存里。`iehistory` 插件按 index.dat 结构解析，但对不同系统版本/页面状态敏感，可能拿不到数据。
- **内存里的标记**：WinINet 缓存记录在内存中带有固定标记字符串 `URL`、`REDR`（重定向）、`LEAK` 等，紧跟其后是 URL 与访问者信息（如 `Visited: Administrator@http://<内网地址>/...`）。这条思路出自 Volatility 官方博客的「scan for internet cache/history」。
- **yarascan 正则**：`-Y "/(URL|REDR|LEAK)/"` 是 YARA 行内正则规则，匹配包含任一标记的内存块；`-p <pid,...>` 限定到 iexplore 进程，输出命中地址的十六进制转储，可直接读到 URL 文本与访问者。
- **memdump + strings**：`memdump -p <pids> -D dump` 把进程地址空间导出为 `<pid>.dmp`；`strings` 抽可打印串后 `grep -i http://`、`sort | uniq -u` 去重，即得该进程内存里出现过的 URL 列表。列表里混有大量 CRL/msdn 等系统访问（原文可见 crl.microsoft.com、msdn 等），需人工筛出真正的访问目标（原文末尾出现内网 http 地址）。

## 触发条件

- 有 Windows 内存镜像且 profile 匹配；
- 镜像里 iexplore 进程仍在（或相关内存页尚未被覆盖）；
- `iehistory` 插件不可用/输出为空，或需要交叉验证。

## 利用步骤

1. `pslist | grep iexplore` 取全部 IE 进程 PID（原文 1904、220、3276、3676）。
2. 方法一：`yarascan -Y "/(URL|REDR|LEAK)/" -p 1904,220,3276,3676`，读 `Rule: r1`、`Owner: Process iexplore.exe Pid <pid>` 命中块的转储（含 `URL`、`Visited: <user>@http://...`）。
3. 方法二：`memdump -p 1904,220,3276,3676 -D dump` → `strings dump/1904.dmp | grep -i http:// | sort | uniq -u`，从 URL 列表中筛出访问目标。
4. 与时间线和其他痕迹（netscan、cmdscan 等）交叉关联。

## PoC

```bash
python vol.py -f image.raw --profile=Win7SP1x86 pslist | grep iexplore
python vol.py -f image.raw --profile=Win7SP1x86 yarascan -Y "/(URL|REDR|LEAK)/" -p 1904,220,3276,3676
python vol.py -f image.raw --profile=Win7SP1x86 memdump -p 1904,220,3276,3676 -D dump
strings dump/1904.dmp | grep -i http:// | sort | uniq -u
```

```text
# yarascan 命中片段（Process iexplore.exe Pid 1904）：URL....  /  Visited: Administrator@http://<内网地址>/...
# strings 输出末尾可见内网 http 地址（原文为 http://192.168.x.x/ 类地址）
```

## 变体与关联

- 关联：[[ctf-forensics-volatility-iehistory-chromehistory-browser-clues]]（同场景的插件路线：iehistory 解析 index.dat 的 file:// 记录、chromehistory 取 Chrome History 与下载链接）。
- 关联：[[ctf-forensics-memory-base64-prefix-browser-history-flag]]（浏览器历史里的 base64 查询词）、[[defense-forensics-volatility2-cmdline-hashdump-netscan-triage]]。
- 变体：YARA 正则也可改为扫 `Visited:` 或 `http://`；Chrome/Firefox 的内存缓存与 History 同样可用 memdump+strings 思路；`filescan | grep index.dat` + `dumpfiles` 可取磁盘上的 index.dat。
- 边界：IE 进程已退出且缓存页被覆盖、或历史被清理时取不到；strings 结果含大量系统 URL，需要去噪。

## 检测与防御

- 取证侧：`iehistory` 输出为空时不要放弃，用 yarascan 正则或 memdump+strings 兜底；IE 进程 PID 要取全。
- 防御/响应：内网 URL 与访问记录会在浏览器进程内存中留存一段时间；涉密环境及时关闭浏览器进程/重启，并做内存清理与最小化浏览。
