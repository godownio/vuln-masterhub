---
id: defense-incident-response-jsp-include-fragment-unicode-backdoor-triage
title: JSP include 片段型后门定位：WEB-INF 片段目录按 mtime 与 Unicode 转义指纹锁定，再沿 include 链找宿主页
type: scenario
domain: defense
path: defense/incident-response
technique: jsp-include-fragment-unicode-escaped-backdoor-triage
tags:
- incident-response
- webshell
- jsp
- java-web
- include
- unicode-escape
- obfuscation
- tomcat
- triage
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1148
  verified_at: '2026-12-13T11:05:47+08:00'
  notes: 已对照原文与39张图核对；include目录mtime表述已修正（error.jsp与3个兄弟文件同为2012-11-26），404.jsp include链与findstr命中一致，无比赛名与source字段
url: /docs/defense/incident-response/defense-incident-response-jsp-include-fragment-unicode-backdoor-triage/
draft: false
kb_aliases:
- JSP include 后门
- WEB-INF 片段目录排查
- Unicode 转义 JSP 后门
- 错误页 include 植入后门
- findstr 查找 include 引用
- include 链追踪
---

## 一句话结论

Java Web 应用被植入「include 片段型」JSP 后门时，恶意代码往往单独放在 `WEB-INF/jsp/include` 这类无法直接 URL 访问的片段目录，再由一个正常可访问的宿主页（本例为错误处理页 `404.jsp`）用 `<%@ include file="..." %>` 静态引入，宿主页即成为后门的访问入口；排查时先按片段文件的修改时间异常与整段 `\uXXXX` 转义的源码形态锁定后门，再用 `findstr` 递归搜索 include 引用找到真正对外可达的宿主页。

## 原理

- **放在片段目录里规避直接访问**：`WEB-INF` 下的 JSP 受 Servlet 容器保护，浏览器不能直接请求，扫描上传目录或常见 webshell 文件名往往发现不了；片段与同目录正常模板组件（compoundEditor.jsp、tech.jsp 等）混在一起，不显眼。
- **静态 include 给片段提供访问入口**：`<%@ include file="..." %>` 在 JSP 编译期把片段源码合并进宿主 Servlet 的生成代码；宿主页（如由容器错误映射自动使用的 404.jsp）一旦被访问，片段就随宿主页进入应用的解析/编译链路，形成「正常页面携带后门」的隐蔽链——访问日志里只出现宿主页，看不到对片段文件的单独请求。
- **Unicode 转义混淆让明文特征与体积启发式同时失效**：本例 error.jsp 整段内容被写成 `\uXXXX` 形式的转义序列，还原后可见 `String xc="5d…abc4b2a76"`、`String pass="world"`、`md5=`、`classX` 等字段——这是冰蝎类 JSP 马的典型特征（`xc` 存 AES key、`pass` 存连接密码），按 `eval`、`Runtime` 等明文关键字匹配不到；冰蝎原生 JSP 马约 2.6KB，整段转义后每字符变 6 字节、体积涨到约 16KB，按 2.6KB 体积初筛同样会漏，必须先识别「整段 `\uXXXX`」形态并还原后再做特征匹配。
- **mtime 是低成本排序信号**：同目录多数正常片段为 2011/3/6，而 error.jsp 与另外 3 个文件（customEditor.jsp、graphicRendererEditor.jsp、staticEditor.jsp）同为 2012/11/26 20:46；mtime 只能把范围收敛到这批文件，还需结合内容形态才能最终锁定 error.jsp；真实入侵中该时间应与访问日志里的写入/上传请求时间窗对齐。
- **引用关系可离线重建**：在应用根目录对片段文件名做全文搜索（`findstr /is error.jsp *`），命中 `exception\404.jsp:<%@ include file="/WEB-INF/jsp/include/error.jsp" %>`，即可确定宿主页，进而判断后门是否随正常页面暴露。

## 触发条件

- 目标为 Java Web 应用（本例为 Windows + Tomcat 上的 ScadaBR），`WEB-INF` 下的 JSP 片段目录可被攻击者写入（上传、文件写入或已有 webshell 落盘能力）。
- 应用存在使用 `<%@ include %>`（或 `<jsp:include>`）引入片段目录文件的页面，且其中某个页面对外可访问（错误页、公共头部/尾部模板等）。
- 排查者能取得服务器文件系统只读权限或磁盘镜像，且文件的 mtime 未被后续操作大规模破坏。
- 仅用于授权应急响应与取证。

## 利用步骤

1. **固定证据**：对 `webapps/<app>/WEB-INF` 等目录打包并记录哈希、获取时间与主机名，先不删除任何文件。
2. **按修改时间筛片段**：列出 JSP 片段并按 mtime 排序，关注与同目录兄弟文件时间明显不一致、或落在入侵时间窗内的文件；本例 include 目录中 error.jsp 等 4 个文件为 2012/11/26 20:46（其余多为 2011/3/6），mtime 用于缩小候选范围，再结合内容形态甄别。
3. **看内容形态**：打开候选片段，若整段为 `\uXXXX` 转义、还原后出现 `String xc=`、`String pass=`、`md5=`、`classX` 等冰蝎类 JSP 马字段，高度可疑为混淆后门；注意整段转义会把体积放大约 6 倍（2.6KB→约 16KB），不能只按原版体积筛。
4. **追 include 链**：在应用根目录执行 `findstr /is error.jsp *`（或 `grep -RIn "error.jsp" .`），筛出含 `<%@ include file=` / `<jsp:include` 的引用行。
5. **确认暴露面**：核实宿主页的可达性（404.jsp 由容器错误页映射自动使用），判断后门是否可被外部触发。
6. **处置**：隔离样本与日志，删除片段并清理宿主页的 include 语句（或还原宿主页），修复上传/写入入口，轮换该主机与应用凭据，并同批排查其他片段文件与 JSP 编译缓存（生成的 `_jsp.java` 中也会留有痕迹）。

## PoC

```bat
:: 在 Web 应用根目录递归搜索对后门片段的 include 引用
C:\Program Files\ScadaBR\webapps\ScadaBR\WEB-INF>findstr /is error.jsp *

:: 命中：
:: exception\404.jsp:<%@ include file="/WEB-INF/jsp/include/error.jsp" %>
:: web.xml:<location>/exception/error.jsp</location>
```

```text
片段内容形态：
还原后：String xc="5d…abc4b2a76"; String pass="world"; … md5= … classX …（冰蝎类 JSP 马字段）

原始形态：整段字符均写成 \uXXXX 转义（\u003d=等号、\u0022=双引号），文件约 16KB。
```

## 变体与关联

- 有干净基线时，先用 [[defense-incident-response-source-diff-md5-webshell-hunt]] 的 diff/MD5 对比收敛出被改文件，再用本卡的 include 链方法确认宿主页与暴露面。
- 特征分级查杀（[[defense-incident-response-dshield-level-webshell-triage]]）对整段转义的内容可能整体漏报，应先做转义还原再跑关键字/特征匹配。
- 与 [[defense-forensics-behinder-jsp-static-key-password-extraction]] 的差异：该卡按冰蝎 JSP 约 2.6KB 的体积与 `String xc`/`String pass` 特征定位并提取 key/密码；本卡的样本整段转义后约 16KB，体积启发式失效，需要先识别转义形态再复用其字段提取方法。
- 转义本身是通用静态免杀手法，见 [[web-java-rce-jsp-godzilla-godmode-unicode-escape-static-bypass]]（哥斯拉上帝模式把整段 code stringToUnicode）；本卡的关注点是后门片段藏在 include 目录并由宿主页引入的定位链。
- 变体：`<jsp:include page=...>` 为运行时包含，片段不必与宿主同时编译，但同样不会在访问日志中留下对片段的直接请求；排查方法相同。
- 关联：错误页/公共模板被篡改的排查思路与 [[defense-incident-response-frontend-watering-hole-js-jsp-tamper-triage]] 的对比基线思想一致（本卡关注服务端 include 片段）。

## 检测与防御

- **检测**：对 `WEB-INF` 等非公开目录做文件完整性/新增监控；定期按 mtime 与「整段 `\uXXXX` 转义」内容特征巡检 JSP 片段；对 `<%@ include %>`/`<jsp:include>` 引用清单做版本化审计。
- **防御**：Web 目录与应用进程最小权限，禁止应用账号之外写入；错误页等模板纳入版本管理与哈希校验；上传/文件写入点做白名单落盘目录，禁止落到 WEB-INF。
- **加固**：包含关系结构化（固定模板白名单），禁止动态拼接 include 路径；监控 JSP 编译生成的 `_jsp.java`/class 缓存中新出现的可疑字符串，并保留足够时长的访问日志用于时间线对齐。
