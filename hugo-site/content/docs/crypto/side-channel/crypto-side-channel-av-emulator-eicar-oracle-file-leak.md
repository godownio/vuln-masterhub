---
id: crypto-side-channel-av-emulator-eicar-oracle-file-leak
title: 杀软模拟器检测作布尔预言机：运行时条件拼接 EICAR，借文件被拦截/删除的差异逐字节泄露服务端文件内容
type: scenario
domain: crypto
path: crypto/side-channel
technique: av-emulator-detection-oracle-file-content-leak
tags:
- side-channel
- oracle
- windows-defender
- eicar
- javascript-emulator
- file-leak
- session-file
- av-oracle
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1274
  verified_at: '2026-12-14T21:12:01+08:00'
  notes: 已对照原文核对：Defender JS 模拟器需 DOM 读取（document.body.innerHTML）才执行、条件拼接 EICAR 由 Math.min 控制补 '*'、二分搜索逐字节泄露 session/快照文件秘密的 gadget 与原文一致；正文未含比赛/题目名，无 sources 字段，路径合法。原文为解题总结，oracle 依赖当年 Defender 引擎行为，卡片已标 medium 置信度与引擎更新边界。
url: /docs/crypto/side-channel/crypto-side-channel-av-emulator-eicar-oracle-file-leak/
draft: false
kb_aliases:
- AV Oracle
- 杀软检测预言机
- Defender 侧信道
- EICAR 条件触发预言机
- 条件构造 EICAR 逐字节泄露
---

## 一句话结论

Windows Defender 的 JS 模拟器会执行被扫描文件中的脚本：若脚本在运行时才拼出 EICAR 测试串并 `eval`，就会触发查杀（文件被阻止访问/删除/内容清空）。把"是否触发查杀"当作布尔预言机——仅当"猜测字节 == 文件中秘密字节"时构造出完整 EICAR——再通过文件是否存活导致的应用行为差异（报错、登录失败等）观察结果，即可用二分搜索逐字节泄露服务器上文件的未知内容。

## 原理

- **模拟器执行**：Defender 核心 `mpengine.dll` 内置 JScript 引擎，会解析被扫描的 HTML 文档并执行其中 JavaScript（包括 DOM 访问）。EICAR 测试文件是标准查杀触发物。
- **静态扫描 vs 运行时构造**：明文 EICAR 串会被静态特征直接命中；但把 EICAR 拆开、在运行时拼接后 `eval`，静态扫描看不到完整串，模拟器执行时却会拼出完整 EICAR 触发查杀。
- **条件构造 = 预言机**：用对象索引加 `Math.min` 控制拼接。例如 `{c:'*'}[Math.min(c,n)]`：猜测值 `c <= n` 时返回 `'*'`（补上 EICAR 末尾字符，凑成完整串 → 查杀），`c > n` 时返回 `undefined`（串不完整 → 不查杀）。于是"是否查杀"等价于判断 `n >= c`，`n` 为文件中某个字节的值。
- **可观察差异**：触发查杀后 Defender 会阻止访问/删除/清空该文件。若应用依赖这个文件（如 PHP session 文件、保存的网页快照），行为随之变化（请求 500、登录态丢失、读取失败），这就是 oracle 的输出。
- **为什么能泄露秘密**：文件内容由"攻击者可控的 HTML/JS 片段 + 未知秘密"拼成，注入的脚本位于文档中且能读到 `document.body.innerHTML`（整份文件内容）。攻击者对每个位置 `idx` 做 0..255 的二分搜索，约 8 次请求确定一个字节。
- **应用前提**：服务器运行 Windows + Defender 实时防护，且攻击者能把脚本写进含秘密的文件——常见于会话文件（用户名字段写入 session 文件）或"服务端抓取 URL 后保存内容"的功能。

## 触发条件

- 目标服务器为 Windows 且 Windows Defender 实时防护开启（Defender 引擎需保留 JS 模拟执行能力）；
- 应用把攻击者可控内容与秘密写进同一个文件（session 文件、抓取快照、缓存文件等），且内容会被 Defender 当作文档解析；
- 攻击者能通过应用行为观察到该文件是否被 Defender 处理（阻止/删除导致的报错、登录失败、读取异常）；
- 秘密位于脚本可读取的位置（如整份文件内容的 `document.body.innerHTML` 中）。

## 利用步骤

1. 确认文件内容结构：找到把可控输入与秘密拼进同一文件的入口（登录资料字段、URL 抓取存储等），并把注入点排布成可执行文档（如用 `</body>` 等闭合原结构，让注入的 `<script>` 位于 body 中）。
2. 构造条件 EICAR gadget（见 PoC），用 `document.body.innerHTML[idx].charCodeAt(0)` 取文件中第 `idx` 个字节。
3. 把 gadget 写进会落盘的内容并触发文件生成；若落盘内容受序列化/转义影响，先确认脚本仍能被执行。
4. 用猜测值 `c` 请求，观察 oracle：文件被查杀 → 应用报错/登录失败等；未查杀 → 正常。
5. 对每个 `idx` 在 0..255 上二分搜索（`detected(c)` ⇔ `n >= c`），收敛出字节值；逐个位置推进直到读完整段秘密。
6. 拿到秘密后完成后续利用（如伪造会话签名、HMAC、反序列化令牌等）。

## PoC

条件 EICAR gadget（占位模板，`${c}` 为猜测字符码、`${idx}` 为文件内偏移）：

```javascript
f = function(n){
  eval('X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H'
       + {${c}:'*'}[Math.min(${c}, n)]);
};
f(document.body.innerHTML[${idx}].charCodeAt(0));
```

二分泄露循环（伪代码）：

```python
def detected(c, idx):        # 发送带 gadget 的请求，返回“文件是否被查杀”
    ...                      # 例：请求返回 500 / 登录失败 => 查杀 => True
def leak(idx):
    l, h = 0, 0x100
    while h - l > 1:
        m = (h + l) // 2
        if detected(m, idx): l = m      # n >= m
        else:                h = m
    return chr(l)
```

说明：EICAR 串末尾的 `*` 即由条件表达式补上，完整串为 `...$H+H*`；模板中的 `$` 在按模板引擎渲染时需按该引擎规则转义（原文用 `$$`）。两种典型落盘形态：一是服务端抓取 URL 内容并保存为文件（URL 中的脚本 + 另一字段的闭合标签拼成文档）；二是 PHP session 文件（用户资料字段写入 payload，秘密在同一 session 文件中）。PoC 为按原文逻辑重写的结构示意。

## 变体与关联

- 变体：触发物不必是 EICAR，任何模拟器可识别的恶意特征都可替代；可观察面也可换成文件大小/内容被清空/权限变化等其它"文件是否被处理"的差异。
- 关联：与 [[crypto-side-channel-profiler-exec-count-password-oracle]] 同为"可观察行为 → 逐字节预言机"的软件侧信道思路；应用层的会话文件落盘与"服务端抓取保存"分别对应 [[web-php-file-inclusion-session-upload-progress-lfi-shell]] 所涉的 session 文件机制与 SSRF/抓取类功能。
- 边界：Defender 引擎更新可能改变模拟器对 JS/DOM 的执行行为，使 gadget 失效；应用不依赖被查杀文件时 oracle 不可观察；非 Windows 或未开 Defender 不成立；文件内容被转义到脚本无法执行时需先绕过。

## 检测与防御

- 检测：服务端文件中出现运行时拼接 EICAR 的脚本特征；同一账号短时间提交大量结构相似、仅个别数字变化的 payload（二分搜索特征）；AV 查杀日志与应用报错/登录失败的强关联。
- 防御：不要把攻击者可控内容与秘密写入同一可被 AV 模拟器解析的文件；session 等敏感数据放数据库或加密存储；对用户可控字段做 HTML/JS 转义，使其无法形成可执行文档；监控 Defender 查杀事件与应用异常的关联；关注 Defender 模拟器行为变化并及时更新引擎。
