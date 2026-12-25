---
id: ctf-forensics-dumpio-webshell-log-blindwatermark-zip-password
title: Web 日志取证还原 base64 eval webshell 通信：mod_dumpio 提取请求体中的图片与加密压缩包，盲水印解码得口令
type: scenario
domain: ctf
path: ctf/forensics
technique: dumpio-webshell-log-blindwatermark-zip-password
tags:
- forensics
- webshell
- log
- apache
- mod-dumpio
- blind-watermark
- zip
- base64
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1092
  verified_at: '2026-12-12T22:04:16+08:00'
  notes: 已对照原文与截图36-42核对：access.log中/upload/1.php、error.log的mod_dumpio请求体还原1=@eval(@base64_decode(...))通信、提取jpg与zip后BlindWatermark解出pass:dataPersonPass123987并在data.csv定位记录；用该口令解压zip一步原文未逐字展示，系由zip加密状态与后续检索推定，置信度medium；未复跑
url: /docs/ctf/forensics/ctf-forensics-dumpio-webshell-log-blindwatermark-zip-password/
draft: false
kb_aliases:
- mod_dumpio 日志取证
- access.log 发现 webshell
- base64 eval 一句话流量还原
- BlindWatermark 盲水印解码
- 盲水印取压缩包口令
- 日志提取上传文件
---

## 一句话结论

当与 Web 日志一起给出 access.log/error.log 时，先在 access.log 里按可疑路径（如 `/upload/1.php`）定位已上传的 webshell，再在 error.log 的 Apache `mod_dumpio` 请求体转储中按 webshell 特征（如参数 `1=@eval(@base64_decode(`）筛出全部通信，把参数 base64 解码即可还原上传/下载的文件内容；其中图片用 Java BlindWatermark 解码可读出隐藏的 `pass:...`，该值就是随后加密压缩包的口令，解开后检索目标数据完成取证。

## 原理

- **两个日志各司其职**：access.log 只记录请求行/状态码，能快速显示攻击者上传了 `1.php` 等 webshell 并反复访问；error.log 在启用 `mod_dumpio`（或类似请求体审计模块）时会把完整 HTTP 请求体写进日志，包含 webshell 参数与 base64 载荷，是还原通信内容的关键。
- **webshell 特征匹配**：一句话木马常用 `参数=@eval(@base64_decode($_POST[...]))` 形式，日志中表现为 `1=@eval(@base64_decode(...`（`@` 在 URL/日志编码中可能写作 `%40`/`*40` 等）。按该模式过滤，可把正常业务噪声排除，只留攻击者操作。
- **base64 还原文件**：webshell 的每次操作（上传、下载、列目录）参数都是 base64，解码后直接得到文件字节或命令输出，因此能从中提取出攻击者上传的 jpg、zip 等文件。
- **盲水印承载口令**：BlindWatermark 类工具把信息以不可见方式嵌入图片频域（如 DWT-DCT-SVD），人眼看不到但用对应工具 `decode` 可恢复；攻击者用图片藏口令、再用该口令加密压缩包，形成「日志→图片→口令→压缩包→数据」的取证链。
- **为什么成立**：日志与 webshell 载荷都是原始通信的忠实记录；盲水印是可逆嵌入算法，水印图未被破坏时必然能解出嵌入文本。

## 触发条件

- 提供 Web 服务器 access.log 与 error.log，且 error.log 启用了请求体转储（mod_dumpio、mod_security audit log 等）。
- 站点被上传过一句话木马，日志中可识别其路径、参数名与编码方式。
- 木马上传/下载的文件在日志载荷中以 base64 形式完整出现。
- 图片使用可逆盲水印工具嵌入信息，且压缩包需要该口令解压。

## 利用步骤

1. 在 access.log 中按时间线与路径统计，找出异常入口（如大量 `/upload/1.php` 请求），确认 webshell 已上传。
2. 在 error.log 中搜索木马特征（如 `eval(base64_decode`、`@eval(@base64_decode`），提取每一次请求的参数名与值。
3. 对参数值做 base64 解码，按文件头（JPEG `FF D8`、ZIP `PK`）识别并还原上传的图片与压缩包。
4. 用盲水印工具解码图片：`java -jar BlindWatermark.jar decode -f <图片> out.jpg`，读出隐藏文本（如 `pass:dataPersonPass123987`）。
5. 用该口令解压压缩包，得到数据表，按题目要求检索目标记录（如指定姓名对应的证件号/手机号）并提交。

## PoC

```text
# 1) access.log 定位 webshell
grep "/upload/1.php" access.log

# 2) error.log 筛 mod_dumpio 中的木马通信（@ 可能被编码为 %40/*40）
grep -E "1.*eval.*base64.*decode" error.log

# 3) 将请求参数 value 做 base64 解码，按 magic 还原 jpg/zip

# 4) 盲水印解码
java -jar BlindWatermark.jar decode -f Untitled1.jpg 1.jpg
# 输出图片上可见：pass:dataPersonPass123987

# 5) 用口令解压 zip，检索目标数据
```

原文通过该流程从日志中还原出锁图标图片与 `Untitled1.zip`，盲水印解出 `pass:dataPersonPass123987`，随后在 data.csv 中定位目标记录。

## 变体与关联

- webshell 流量解码的其它编码器（冰蝎/哥斯拉/蚁剑）见 [[defense-forensics-chopper-php-webshell-eval-base64-traffic]]、[[defense-forensics-behinder-php-webshell-traffic-decrypt]]、[[defense-forensics-antsword-encoder-traffic-decode-features]]。
- 盲水印提取的频域算法与参数细节见 [[ctf-forensics-dwt-qim-gchannel-dct-svd-bchannel-dual-watermark]]；盲水印口令也常被用于压缩包/KeePass，见 [[ctf-forensics-pcap-frontend-aes-login-password-and-memory-anomalous-process-trace]]。
- 边界：日志未开请求体转储、载荷被 TLS 加密、图片被二次压缩破坏水印时，该链断在对应环节，需要改从磁盘镜像/内存镜像中取文件与口令。

## 检测与防御

- 防御：生产环境默认关闭 `mod_dumpio` 等请求体全量转储，审计日志按需开启并脱敏；对上传目录做执行隔离与文件类型校验，防止 webshell 落地。
- 检测：access.log 中出现新上传的可执行脚本随后被高频 POST；error.log 中出现 `eval(base64_decode` 等一句话特征；图片中携带盲水印可被专用工具检出。
- 取证规范：保留原始日志与文件哈希，恢复出的口令与解压数据单独存档，避免二次污染证据。
