---
id: web-generic-xss-flash-swf-jpexs-sink-regex-flashvars-trace
title: Flash SWF XSS 挖掘：JPEXS 反编译导出 + 危险 sink 正则扫描（getURL/navigateToURL/ExternalInterface.call/clicktag）+ flashvars 跟踪 + debug 播放器 flashlog 验证
type: scenario
domain: web
path: web/generic/xss
technique: flash-swf-xss-jpexs-sink-regex-flashvars-flashlog
tags:
- xss
- flash
- swf
- jpexs
- flashvars
- actionscript
- vulnerability-hunting
- methodology
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1393
  verified_at: '2026-12-19T20:26:55+08:00'
  notes: 已对照原文及图01-03核对：JPEXS Export selection、extract-endpoints -c/-k/默认、flash-regexp.sh规则表(geturl clicktag/_root/_global、navigateToURL、ExternalInterface.call)、mm.cfg(trace)与libflashplayer_debug.so替换、testflash.php?__swf=传参、flashlog.txt看trace、ctrl+shift+F跟踪flashvars/geturl、危险方法名清单与AS2/AS3未初始化全局变量均与原文一致；原文无受影响版本未填；未实测；dedup仅related案例卡(flash-swf-parameter-injection)不同因此保留
url: /docs/web/generic/xss/web-generic-xss-flash-swf-jpexs-sink-regex-flashvars-trace/
draft: false
kb_aliases:
- JPEXS 反编译 SWF
- Flash XSS 挖掘
- extract-endpoints 扫描 SWF
- flash-regexp clicktag 正则
- flashvars 参数跟踪
- mm.cfg flashlog trace
- SWF 危险方法名清单
---

## 一句话结论

审计 Flash SWF 的 XSS 时，用 JPEXS Free Flash Decompiler 把 SWF 全部导出为 ActionScript，先按规则表 grep 危险 sink（`getURL`、`navigateToURL`、`ExternalInterface.call`、`clicktag`、`loadVariables`、`loadMovie`、`htmlText` 等）与可被 URL/FlashVars 填充的全局入口（AS2 `_root`/`_global`/`_level0`、AS3 `root`/`loaderInfo`/`parameters`）；再在 JPEXS 里搜 `flashvars` 把参数从初始化跟踪到最终使用，用 debug 版 Flash Player（`mm.cfg` 开 trace → `flashlog.txt`）配合自建测试页把参数逐个喂给 SWF，确认哪些参数流入 sink 可执行 XSS。

## 原理

- **SWF 为什么会有 XSS**：SWF 由 Flash 插件在页面同源上下文里执行：AS2 的 `getURL()` 与 AS3 的 `navigateToURL()` 可导航到 `javascript:`/`data:` URI；`ExternalInterface.call` 把参数拼进 JS 调用在宿主页面执行；`htmlText`/`htmlVar` 可写入 HTML；`loadVariables`/`loadMovie`/`XML.load`/`LoadVars`/`NetStream.play` 等会加载对象或发送/接收数据。若这些 sink 吃的是 FlashVars/URL 参数或未初始化的全局变量，就构成参数注入型 XSS。
- **反编译与导出**：JPEXS 打开 SWF 后 `ctrl+a` 全选 → 右键 `Export selection` 导出全部脚本/资源；导出目录常带 `*_1` 之类重复分片，用 `find <export_dir> -type f -name "*_[0123456789]*" -exec rm {} \;` 删除重复文件。
- **批量提取与规则扫描**：`extract-endpoints -d <export_dir> -n "" -r -e "*" -v 1` 递归扫描导出源码中的端点/敏感函数与 `root.loaderInfo.parameters`；加 `-c` 找注释、加 `-k` 找 hash 或关键字。再用 `flash-regexp.sh` 跑 `flash-regexp.txt` 规则表（每行 `类别;;说明;;正则`，脚本用 `awk -F ";;"` 取第三段正则并 `egrep -ri`），可命中高危行：
  - `geturl\(.*clicktag.*\)`（clickTAG 广告参数注入）
  - `geturl\(.*(_root\.|_level0\.|_global\.).*\)`（getURL 输入来自未初始化全局）
  - `geturl\([^'".]*\)`（getURL 参数非字面量）
  - `navigateToURL\([^'".]*\)`（navigateToURL 参数非字面量）
  - `ExternalInterface\.call\(.*(_root\.|_level0\.|_global\.).*\)`
- **危险方法名（sink）清单**：`loadVariables()`、`getURL()`/`getURLBlankVar()`/`getURLParentVar()`/`getURLJSParam()`、`loadMovie()`/`loadMovieVar()`/`loadMovieNum()`、`FScrollPane.loadScrollContent()`、`LoadVars.load`/`LoadVars.send`、`XML.load('url')`/`XML.sendAndLoad('url')`、`Sound.loadSound('url', isStreaming)`、`NetStream.play('url')`、`flash.external.ExternalInterface.call(...)`、`externalInterface.addCallback`、`htmlText`、`htmlVar`、`loadClip`、`AddDLL`；会加载对象或收发数据的还有 `XMLLoader`、`AMFService`、`SWFLoader`、`URLRequest`、`URLLoader`、`URLStream`、`LocalConnection`、`SharedObject`、`getDefinition`。
- **未初始化全局变量即入口**：AS2 `_root`、`_global`、`_level0`；AS3 `root`、`loaderInfo`、`parameters`——它们会被 URL/FlashVars 填充（如 `root.loaderInfo.parameters["config"]`），sink 参数里出现这些对象即提示输入可外部控制。
- **参数跟踪**：JPEXS 中 `ctrl+shift+F`（Ignore case）搜 `flashvars`，从初始化一路跟到最终使用；搜危险方法名（如 `geturl`）反向跟踪参数来源，判断是否受控。
- **动态验证**：把插件换成 debug 版（`cp libflashplayer_debug.so libflashplayer.so`），写 `~/mm.cfg`（`ErrorReportingEnable=1`、`TraceOutputFileEnable=1`、`MaxWarnings=50`、`AS3Trace=1`）开启 trace，`tail -f ~/.macromedia/Flash_Player/Logs/flashlog.txt | grep -a -v AVMINF` 看 `trace()` 输出；用自建测试页 `testflash.php?__swf=<swf>&param1=value1...` 把参数逐个喂给 SWF，从日志确认参数被读入/流入 sink。
- **边界**：现代浏览器默认禁用 Flash，仅在遗留/内部系统与旧环境有效；trace 需 debug 播放器；混淆过的 ActionScript 仍需人工跟踪；结论依赖 SWF 版本与参数是否真的来源于请求。

## 触发条件

- 目标站点用 `<object>/<embed>` 嵌入 SWF（广告 clickTAG、播放器、上传组件、旧富文本/字体替换组件等），且参数来自 URL 或 FlashVars。
- 能下载 SWF；本机有 JPEXS、debug 版 Flash Player（Projector 或插件）与可用浏览器/独立播放器。
- SWF 中存在把外部参数或全局变量流入危险 sink 的代码路径。

## 利用步骤

1. `wget` 下载 SWF；JPEXS 打开 → `ctrl+a` → 右键 `Export selection` 导出；清理 `*_1` 重复文件。
2. 用 `extract-endpoints`（`-c` 注释 / `-k` 关键字 / 默认端点）与 `flash-regexp.sh` 规则表（clicktag、geturl、navigateToURL、ExternalInterface.call）筛出候选 sink 行。
3. JPEXS 中搜 `flashvars` 正向追踪参数；搜 `geturl` 等危险方法名反向跟踪参数来源。
4. 配置 debug Flash Player + `mm.cfg` 开 trace；用测试页把参数带进 SWF（`?__swf=<SWF>&param=value`），在 `flashlog.txt` 中观察 trace 输出的参数值。
5. 确认参数流入 sink 后，按 sink 类型填 payload（`getURL`/`navigateToURL` 用 `javascript:`/`data:`，`ExternalInterface.call` 用引号闭合逃逸，HTML 注入用 `asfunction:` 等）验证 XSS。

## PoC

```text
~/.macromedia/macromedia.cfg（或 ~/mm.cfg）：
  ErrorReportingEnable=1
  TraceOutputFileEnable=1
  MaxWarnings=50
  AS3Trace=1

# 插件 debug 版替换 + 看 trace 日志
cd /usr/lib/adobe-flashplugin && cp libflashplayer_debug.so libflashplayer.so
tail -f ~/.macromedia/Flash_Player/Logs/flashlog.txt | grep -a -v AVMINF

# 本地测试页传参
firefox 'http://127.0.0.1/testflash/testflash.php?__swf=<MYSWF>.swf&param1=value1&param2=value2'
```

```text
flash-regexp 规则表（类别;;说明;;正则）摘录：
  geturl\(.*clicktag.*\)
  geturl\(.*(_root\.|_level0\.|_global\.).*\)
  geturl\([^'".]*\)
  navigateToURL\([^'".]*\)
  ExternalInterface\.call\(.*(_root\.|_level0\.|_global\.).*\)
```

```text
JPEXS 关键词：ctrl+shift+F + Ignore case -> flashvars / geturl
extract-endpoints -d <export_dir> -n "" -r -e "*" -v 1     # 端点/敏感函数
extract-endpoints -d <export_dir> -n "" -r -e "*" -v 1 -c  # 注释
extract-endpoints -d <export_dir> -n "" -r -e "*" -v 1 -k  # 关键字/hash
```

## 变体与关联

- 变体：AS3 以 `loaderInfo.parameters`/`root.loaderInfo.parameters` 读参数时按同样路径跟踪；`ExternalInterface.addCallback` 暴露给 JS 的方法名也是入口。
- 变体：可用命令行反编译器/工具批量导出并配合 YARA、Burp/Fiddler 看 `<object>` 的 FlashVars；Ruffle 等模拟器可辅助调试。
- 关联：[[web-generic-xss-flash-swf-parameter-injection]]（已见的 SWF 参数注入实例：sIFR getURL 与 ZeroClipboard ExternalInterface 注入）、[[web-generic-xss-flash-as2-as3-geturl-externalinterface-asfunction-payloads]]（分 sink 的 Flash XSS payload）、[[web-generic-xss-auto-trigger-tag-event-vectors]]（通用 XSS 标签/事件向量）。
- 边界：Flash 已停止支持；`ExternalInterface` 需 `allowscriptaccess` 允许；trace 只对 debug 播放器可见；混淆代码需手工跟踪。

## 检测与防御

- **防御**：移除/替换 Flash 组件；对 SWF 参数做白名单与类型校验，禁止参数进入 `getURL`/`navigateToURL`/`ExternalInterface.call`/`htmlText`；设 `allowscriptaccess=sameDomain` 或 `never`；CSP 限制 `javascript:`/`data:` 导航；禁用不必要插件。
- **检测/审计**：对站点上全部 SWF 做同样反编译扫描（危险 sink 正则 + flashvars 跟踪），把 clicktag 类广告参数列为重点；页面侧检测 FlashVars/查询参数中含引号、`javascript:`、`data:` 的请求。
- **响应**：下线脆弱 SWF（或用纯 JS 重写），清理页面嵌入代码中的 FlashVars 透传。
