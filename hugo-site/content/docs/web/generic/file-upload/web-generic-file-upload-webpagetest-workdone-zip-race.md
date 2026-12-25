---
id: web-generic-file-upload-webpagetest-workdone-zip-race
title: WebPageTest workdone.php 任意 zip 上传解压 + SecureDir 扩展名黑名单删除竞态：并发抢 PHP 执行窗口 RCE
type: scenario
domain: web
path: web/generic/file-upload
technique: zip-extract-blacklist-unlink-race
tags:
- web
- php
- file-upload
- race-condition
- zip
- webshell
- rce
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1345
  verified_at: '2026-12-17T04:21:22+08:00'
  notes: 已对照原文全文与截图核对：workdone.php 133-136 行 ExtractZipFile/CompressTextFiles、321 行 SecureDir、common_lib.inc 2322-2347 行黑名单 chmod/unlink 递归、测试 ID 171124_GW_9、双 Burp Intruder 200+ 线程与截图 200 响应 phpinfo 均一致；原文明确为未认证 WebPageTest 实例与已修复的 0day，未给出具体受影响版本号，cve 留空正确；dedup 候选均为 related；无 sources/URL/作者信息。已把正文中'作者观察到'改为'原文指出'。
url: /docs/web/generic/file-upload/web-generic-file-upload-webpagetest-workdone-zip-race/
draft: false
kb_aliases:
- WebPageTest 0day RCE
- WebPageTest workdone.php 任意文件上传
- SecureDir 竞态
- workdone.php zip race
- WebPageTest unauthenticated RCE
---

## 一句话结论

WebPageTest 的 `/www/work/workdone.php` 本应只允许 `REMOTE_ADDR == 127.0.0.1` 的本机 test agent 调用，但配合 `Fastly-Client-IP` 头伪造可远程调用；该脚本把上传的 zip 原样解压到测试工作目录后，才由 `SecureDir()` 递归扫描并 `unlink()` 掉 php 等可执行后缀的文件——攻击者用恶意 zip 写入 PHP 并在删除前的 TOCTOU 窗口内高并发请求它，PHP 被执行后写出持久 WebShell，形成未认证 RCE。

## 原理

- **入口**：`/www/work/workdone.php` 是 WebPageTest test agent 完成测试后回传结果的脚本，开头用 `!strcmp($_SERVER['REMOTE_ADDR'], "127.0.0.1")` 限定只有本机（127.0.0.1）可调用。`www/common.inc` 第 70 行 `if (isset($_SERVER["HTTP_FASTLY_CLIENT_IP"])) $_SERVER["REMOTE_ADDR"] = $_SERVER["HTTP_FASTLY_CLIENT_IP"];` 让请求头 `Fastly-Client-IP: 127.0.0.1` 直接覆盖 `REMOTE_ADDR`，于是可远程通过本机校验。
- **任意 zip 解压**：`workdone.php` 133–136 行：
  ```php
  if (isset($_FILES['file']['tmp_name'])) {
    ExtractZipFile($_FILES['file']['tmp_name'], $testPath);
    CompressTextFiles($testPath);
  }
  ```
  未做文件内容/条目校验就把上传的 zip 解压到 `$testPath`（该测试 ID 对应的工作目录，Web 可访问），zip 内任意文件（包括 `.php`）都会先落盘。
- **SecureDir 黑名单删除**：`workdone.php` 321 行调用 `SecureDir($testPath)`（`www/common_lib.inc` 2322–2347 行）。它递归 `scandir($path)`，对每个文件取 `pathinfo($file)['extension']` 转小写；若扩展名不含 `php`/`pl`/`py`/`cgi`/`asp`/`js`/`rb`/`htaccess`/`jar` 任一子串则 `chmod 0666`，否则先 `chmod 0666` 再 `unlink($filepath)`；遇到目录则递归。
- **为什么可利用**：解压发生在 133–136 行，删除发生在 321 行的 `SecureDir` 调用，中间还有 `CompressTextFiles` 等处理逻辑，且 `SecureDir` 是遍历同目录所有文件/子目录后才删到目标文件。因此从“PHP 文件被解压到 Web 目录”到“被 `unlink`”之间存在明显的时间窗口；窗口内该 PHP 文件可被 Web 服务器正常解析。
- **竞态放大**：单个窗口短且不稳定，但攻击者可以并发持续重放上传（让 PHP 文件反复出现/延长存在时间）并同时并发 GET 该 PHP 的 URL，只要有一次请求落在窗口内即执行 payload；payload 只需执行一次并写出持久文件（或直接执行命令），之后临时文件被删也不影响结果。原文用两个 Burp Intruder（一个上传、一个访问），线程提到 200 以上，并建议用 Turbo Intruder 提高发包效率。
- **前置测试 ID**：`$testPath` 依赖一个已存在/合法的测试 ID。原文先匿名访问 WebPageTest 首页对 `https://google.com` 跑一次 Traceroute，从重定向的 `/result/<testId>/` URL 得到有效测试 ID（如 `171124_GW_9`），随后再调用 `workdone.php`。
- **认证面**：WebPageTest 需在 `settings.ini` 显式开启认证才会拒绝匿名访问，原文指出多数实例（包括其发现的两个目标）都没开认证；即使开了认证，本链的 `workdone.php` 入口仍需本机校验，而该校验可被上述头伪造绕过。

## 触发条件

- 目标部署 WebPageTest（WPO-Foundation）且为未认证匿名可用的实例（或因头伪造可绕过本机校验）；
- 可直接访问源站，能够自行设置 `Fastly-Client-IP` 请求头（前置代理不覆盖该头）；
- 能取得一个有效测试 ID（匿名发起一次 traceroute/测试即可），使 `$testPath` 目录存在且可写；
- 解压后的测试工作目录位于 Web 可访问路径，Web 服务器会解析其中 `.php`；
- 可对上传与访问接口发起高并发（原文 200+ 线程，双 Intruder）。

## 利用步骤

1. 访问 WebPageTest 首页，对任意 URL（如 `https://google.com`）执行 Traceroute（或普通测试），从跳转后的 URL `/result/<testId>/` 记下 test ID（如 `171124_GW_9`）。
2. 制作恶意 zip，内含 `shell.php`（例如 `<?php echo "pwn"; system($_GET['c']); ?>`，或写入持久 webshell 的 payload）。
3. 用 Burp Intruder 高并发重放 `POST /work/workdone.php`：`Fastly-Client-IP: 127.0.0.1`，multipart 字段 `file` 为恶意 zip，并带上第 1 步的 test ID 等参数（按 workdone.php 源码确认参数名）。
4. 同时用另一个 Burp Intruder / Turbo Intruder 高并发 GET 解压出的 PHP 路径（如 `/work/<testId>/shell.php`；原文访问侧以连续变化的 payload 作为文件名/编号枚举）。
5. 当某次响应返回 200 且输出 PHP 执行结果（原文截图为 `phpinfo()` 页面）即命中；用该执行窗口写入持久 WebShell 或反弹 shell，完成 RCE。

## PoC

原文未提供可直接运行的完整脚本，仅给出源码片段与 Burp Intruder 结果截图（200 响应为 phpinfo 页面）。核心请求骨架：

```http
POST /work/workdone.php HTTP/1.1
Host: <target>
Fastly-Client-IP: 127.0.0.1
Content-Type: multipart/form-data; boundary=----Boundary

------Boundary
Content-Disposition: form-data; name="file"; filename="x.zip"
Content-Type: application/zip

<zip 内包含 shell.php 的二进制内容>
------Boundary--
```

```text
并发：上传侧（Intruder/Turbo Intruder，200+ 线程）持续 POST workdone.php
     访问侧（Intruder，200+ 线程）持续 GET /work/<testId>/shell.php
命中判定：访问侧出现 200 且返回 phpinfo/命令输出
```

## 变体与关联

- 通用同源手法：[[web-generic-file-upload-save-then-validate-race]]（先落盘后校验删除的竞态）；[[web-generic-file-upload-zentao-importminiprogram-zip-extract-race]]（zip 解压后立即 unlink 的竞态）；[[web-generic-file-upload-cookie-admin-htaccess-png-race-webshell]]（双文件竞态）。
- 本卡前置的 127.0.0.1 伪造成分：`Fastly-Client-IP` 头覆盖 `REMOTE_ADDR` 详见 `web-generic-auth-fastly-client-ip-remote-addr-spoof`。
- 变体：`SecureDir` 的扩展名判定是子串匹配（`strpos($ext,'php')===false` 等），php5/phtml 等也会被删；理论上的绕过点是名单之外的 Web 可执行后缀（如 `pht`/`phar` 视环境）或 `.user.ini`，但原文走的是竞态路径，未验证扩展名绕过。
- 变体：若 `SecureDir` 递归遍历的目录中放置大量杂文件或子目录，可拉长删除前的窗口，提高命中率。

## 检测与防御

- 检测：`/work/workdone.php` 来自非 127.0.0.1 来源的 POST；请求携带 `Fastly-Client-IP`/`X-Forwarded-For` 等头且源站不在 CDN 回源白名单；测试工作目录出现 zip 上传与 `.php` 文件、短时间内大量对 `/work/<testId>/*.php` 的 404/200 请求；`SecureDir` 的 `unlink` 日志异常频繁。
- 修复/缓解：升级 WebPageTest 到修复版本；对 `workdone.php` 的上传做来源校验（不要信任可伪造头，必要时校验 test agent 令牌）；对上传 zip 做条目白名单/路径规范化校验，解压目录禁止脚本解析（`php_admin_flag engine off`、独立域名或对象存储）；删除前先校验，或把 `SecureDir` 移到解压前/改用白名单并避免先落盘再删。
- 加固：为 WebPageTest 私有实例开启 `settings.ini` 认证，限制实例只允许必要来源访问。
