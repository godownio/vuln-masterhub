---
id: web-generic-race-condition-php-file-write-usleep-overwrite-window-flag-read
title: PHP file_put_contents 写 flag → usleep(100000) → 覆写 Too slow! 的时间窗竞争：并发灌写请求维持窗口 + 轮询 uploads/sha1(REMOTE_ADDR)/flag 读 flag
type: scenario
domain: web
path: web/generic/race-condition
technique: php-usleep-file-overwrite-window-race-flag-read
tags:
- web
- php
- race-condition
- toctou
- usleep
- file-write
- file-read
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:34:26+08:00'
  notes: 已对照原文与截图核对：uploadsomething.php 的 Referer 检查、uploads/sha1(REMOTE_ADDR)/ 路径、file_put_contents 写 flag→usleep(100000)→覆写 Too slow!、Burp Intruder Null payloads 200 与轮询脚本均与原文一致；卡内flag以占位符代替；本卡无 cve 字段（已 validate 通过），无 affected_versions。
url: /docs/web/generic/race-condition/web-generic-race-condition-php-file-write-usleep-overwrite-window-flag-read/
draft: false
kb_aliases:
- usleep 时间窗竞争
- usleep(100000) 竞态读 flag
- 文件覆写前窗口读 flag
- Burp Intruder Null payloads 200
- file_put_contents 竞态
- uploads sha1 REMOTE_ADDR 路径
---

## 一句话结论

uploadsomething.php 先把含 flag 的内容 `file_put_contents` 写入 `uploads/<sha1($_SERVER['REMOTE_ADDR'])>/<filename>`，再 `usleep(100000)` 停 100ms，最后把同一文件覆写成 `"Too slow!"`。文件路径由客户端 IP 的 sha1 决定、可预测，入口只检查 Referer 是否存在。攻击者一边用 Burp Intruder Null payloads（200 并发）不断重放写请求，让文件反复回到「刚写 flag、尚未被覆盖」的窗口；一边用脚本死循环 GET 该可预测路径，在某个 100ms 窗口内读到 flag。

## 原理

- 相关代码（原文 uploadsomething.php 片段；flag 值以占位符代替）：

```php
$referer = $_SERVER['HTTP_REFERER'];
if (isset($referer) !== false) {
    $savepath = "uploads/" . sha1($_SERVER['REMOTE_ADDR']) . "/";
    // ...
    $content = '<flag>';
    file_put_contents("$savepath" . $_GET['filename'], $content);
    $msg = 'Flag is here,come on~ ' . $savepath . htmlspecialchars($_GET['filename']) . "";
    usleep(100000);
    $content = "Too slow!";
    file_put_contents("$savepath" . $_GET['filename'], $content);
}
```

- **时间窗**：第一次写入（flag）到第二次覆写（"Too slow!"）之间有 `usleep(100000)` = 100ms。窗口结束后，文件内容必为 "Too slow!"——单次请求后直接访问只能拿到 "Too slow!"（原文截图）。只有在这 100ms 内读到文件才有 flag。
- **路径可预测**：目录是 `uploads/` + `sha1($_SERVER['REMOTE_ADDR'])` + `/`。攻击者知道自己到目标的源 IP（原文为 127.0.0.1），可算 `sha1("127.0.0.1") = 4b84b15bff6ee5796152495a230e45e3d7e947d9`，直接拼出读取 URL `…/uploads/4b84b15bff6ee5796152495a230e45e3d7e947d9/flag`；文件名由 `filename` 参数自己定（如 `flag`）。
- **竞争策略**：单次写+读太难压中 100ms。原文两条腿同时走：
  1. Burp Intruder 把 `GET /uploadsomething.php?filename=flag&content=111`（需带 Referer）用 Null payloads 类型 Generate 200 个，start attack 并发重放——每个到达的请求都会重写 flag、进入自己的 100ms 休眠窗口，多个窗口重叠让文件大部分时间处于 flag 状态；
  2. Python requests 死循环轮询该路径，输出在 flag 与 "Too slow!" 之间交替（原文截图），命中的 flag 即被打印。
- **Referer 门槛**：`$referer = $_SERVER['HTTP_REFERER']; if (isset($referer) !== false)`——不带 Referer 头时 `$_SERVER['HTTP_REFERER']` 不存在 → `$referer` 为 null → `isset($referer)` 为 false，返回 "you can not see this page"；从 index.php 的 `<a href="uploadsomething.php">flag is here</a>` 点进去浏览器自动带 Referer，或直接在请求里加 `Referer:` 头即可。
- **为什么成立**：两次写之间有明显休眠，文件存在「含敏感内容的中间态」且该中间态可被外部读；并发请求把窗口重叠放大，轮询足够快就能命中。本质是 TOCTOU/时间窗竞态 + 可预测路径。

## 触发条件

- 服务端先把敏感内容写入文件、延迟后再覆盖（sleep/usleep/外部调用等），存在可读窗口；
- 目标路径可被攻击者推算（本例由 REMOTE_ADDR 的 sha1 决定，文件名自选）；
- 读写接口能从外部并发访问（无鉴权，或如本例只校验 Referer 存在性）；
- 攻击者能并发重放大量请求并高频轮询（Burp Intruder / 多线程脚本）。

## 利用步骤

1. 找入口：index.php 弱比较绕过（另卡）后页面给出 `<a href="uploadsomething.php">flag is here</a>`；点进去或直接带 Referer 请求 uploadsomething.php。
2. 确认 Referer 检查：带 Referer 返回页面/提示，不带返回 "you can not see this page"。
3. 触发一次写入：`GET /uploadsomething.php?filename=flag&content=111` → 回显 `Flag is here,come on~ uploads/<sha1>/flag`，拿到路径规则。
4. 访问 `uploads/<sha1(你的IP)>/flag` 验证：已被覆写为 "Too slow!"。
5. Burp Intruder：把写请求 Send to Intruder → Positions 点 Clear（无 payload 位置）→ Payloads 选 Null payloads、Generate 200 → Start attack 并发重放。
6. 同时运行轮询脚本：（原文写法）

```python
import requests as r
r1 = r.Session()
while True:
    r2 = r1.get("http://127.0.0.1/parse_str/uploads/4b84b15bff6ee5796152495a230e45e3d7e947d9/flag")
    print(r2.text)
```

7. 输出中 flag 内容与 "Too slow!" 交替出现，取 flag（`parse_str` 为原题目录名，换目标时去掉）。
8. 也可用多线程/协程直接并发写+读，替代 Burp。

## PoC

```python
# 轮询端：死循环读可预测路径
import requests
s = requests.Session()
url = "http://<host>/uploads/4b84b15bff6ee5796152495a230e45e3d7e947d9/flag"  # sha1("127.0.0.1")
while True:
    print(s.get(url).text)
```

```http
# 灌写端：Burp Intruder 用 Null payloads 生成 200 份并发重放（必须带 Referer）
GET /uploadsomething.php?filename=flag&content=111 HTTP/1.1
Host: <host>
Referer: http://<host>/index.php
```

## 变体与关联

- [[web-php-file-inclusion-upload-then-unlink-race-include-webshell]]：上传后删除的时间窗竞态（目标是包含执行）。
- [[web-php-deserialization-write-unlink-transient-file-race-rce]]：瞬时文件写入-删除竞态。
- [[binary-pwn-multithread-check-sleep-use-race-flag-read]]：同类「检查后 sleep 再操作」的竞态读 flag。
- [[web-generic-race-condition-go-shared-check-variable-path-bypass]]：进程间共享检查变量的路径竞态。
- 变体：窗口由 sleep/usleep、外部调用、锁等待等产生；灌请求可用 Burp Null payloads / turbo intruder / 多线程脚本，轮询可用 requests/asyncio/curl 循环；路径可预测性来自 sha1(IP)、md5(用户名)、时间戳等。
- 边界：路径不可预测（随机名或需登录态）需先解决路径泄露；窗口极短需提高并发与轮询频率；若写入用「写临时文件 + 原子 rename」上线则无中间态。

## 检测与防御

- 修复：不要先写敏感内容再覆盖——直接只写最终内容；敏感文件放 Web 不可访问处或私有目录；文件权限最小化（原文 0777 过宽）；文件命名随机化。
- 检测：同一 IP 短时间大量重复请求同一写接口 + 高频读同一文件的模式；「只判断 Referer 是否存在」这种伪前置校验本身就是缺陷，应改为会话/权限校验。
