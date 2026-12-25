---
id: web-generic-file-inclusion-springboot-filedownload-proc-self-fd-jar-read
title: Spring Boot 的 /api/fileDownload?fileName= 任意文件读：枚举 /proc/self/fd/N 取出运行中 JVM 已打开的 fat jar/源码（含 /etc/passwd、进程启动信息）
type: scenario
domain: web
path: web/generic/file-inclusion
technique: springboot-filedownload-arbitrary-read-proc-self-fd-open-jar
tags:
- file-read
- lfi
- springboot
- java
- proc-self-fd
- jar
- docker
- source-disclosure
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1331
  verified_at: '2026-12-16T20:53:07+08:00'
  notes: 已对照原文全文及图片核对：/api/fileDownload?fileName= 直接读文件，/etc/passwd 与 /proc/self/fd/15 枚举定位 jar，DeserializeDemoController、fastjson 1.2.51 与原文一致；无比赛名/来源；dedup 仅自身 exact，related 候选（Spring Boot 下载目录穿越、Jolokia logback 等）非同链；原文无受影响版本，未设 affected_versions。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-springboot-filedownload-proc-self-fd-jar-read/
draft: false
kb_aliases:
- fileDownload 任意文件读取
- /proc/self/fd 读源码
- Spring Boot fat jar 读取
- fileName 参数读文件
- 枚举 fd 拿 jar
---

## 一句话结论

Spring Boot 应用的 `/api/fileDownload?fileName=<路径>` 直接把 `fileName` 当服务器文件路径读取并回传（`fileName=/etc/passwd` 即得系统文件）；拿不到源码时枚举 `/proc/self/fd/0..N`，其中一个是 JVM 正打开着的可执行 fat jar——`/api/fileDownload?fileName=/proc/self/fd/15` 会把 jar 当普通文件下载回来，解包反编译 `BOOT-INF/classes` 即得全部 Java 源码（原文用此定位到一个 fastjson 反序列化 Controller）。

## 原理

- **任意文件读**：接口 `GET /api/fileDownload?fileName=/etc/passwd` 无路径白名单/规范化，直接按传入路径打开文件并把内容作为响应返回（原文环境为 Spring Boot + JDK8 的 Docker 容器）。
- **`/proc/self/fd/N` 是什么**：Linux 的 `/proc/self/fd/` 目录列出当前进程打开的每个文件描述符，其软链指向真实文件；读取 `/proc/self/fd/N` 等价于打开该 fd 对应的文件（即使原路径被删或不可读，只要 fd 还开着就能读）。对运行中的 JVM 而言，`java -jar app.jar` 的 jar 文件是一个始终打开的 fd，入口 `1.txt` 又提示 “Springboot + JDK8(openjdk 1.8.0_181) + Docker、You can not exec commands~”，因此枚举 0–N 的 fd 号就能把 jar 拉下来。
- **为什么能拿源码**：Spring Boot 可执行 jar 里 `BOOT-INF/classes/` 就是项目编译产物；下载后用 `jar xf`/`unzip` 解包再反编译（如 jadx、cfr、idea）即还原 Controller/Service 源码（如 `DeserializeDemoController`），继续找出 fastjson 1.2.51 等反序列化面。
- **辅助信息**：同一读文件原语还能读 `/etc/passwd`、`/proc/self/cmdline`、`/proc/self/environ`、启动脚本等做资产定位；即使 `fileName` 被加黑名单（如过滤 `../`），绝对路径 `/proc/...` 本身无需穿越。

## 触发条件

- Web 应用提供按 `fileName`/`path`/`file` 等参数读文件并回传内容的接口（下载、附件、预览、日志查看），未做目录白名单或 `realpath` 校验。
- 接口在 Linux 容器/主机上运行，`/proc` 已挂载（默认）。
- 进程以文件形式加载 jar/字节码（`java -jar xxx.jar`）或保持打开重要文件；`/proc/self/fd` 可被读。
- 攻击者已拿到可访问该接口的会话/权限（原文先经 token 伪造变成 admin 才看到 1.txt 和接口）。

## 利用步骤

1. 找到或猜出下载接口：原文 `/api/fileDownload?fileName=/etc/passwd` 直接返回文件。
2. 用同一接口读 `/proc/self/cmdline`、`/etc/passwd`、启动脚本等确认环境（提示：Springboot + JDK8 + Docker，无法执行命令）。
3. 枚举 `/proc/self/fd/0`…`/proc/self/fd/50`（Burp Intruder/脚本遍历），有效响应会返回二进制 jar 或其它打开的文件；原文 `fileName=/proc/self/fd/15` 返回网站 jar。
4. 保存为 app.jar → `unzip app.jar` / `jar xf` → 反编译 `BOOT-INF/classes/*.class`（或 `python -m zipfile`）读源码。
5. 从源码里找 `DeserializeDemoController`、fastjson 1.2.51 + SerialKiller 等下一段利用面（原文在此“未完待续”）。

## PoC

```http
GET /api/fileDownload?fileName=/etc/passwd HTTP/1.1
Host: target
Cookie: <登录态/伪造后的 token>

---
HTTP/1.1 200 OK
(root:x:0:0:...)
```

```bash
# 枚举 /proc/self/fd 找到 jar
for i in $(seq 0 64); do
  curl -s -o "fd_$i.bin" "http://target/api/fileDownload?fileName=/proc/self/fd/$i"
  file "fd_$i.bin"   # 找 Zip archive / Java archive
done
# 解包反编译
unzip -q fd_15.bin -d app && ls app/BOOT-INF/classes
```

注：PoC 按原文请求整理（哪个 fd 号对应 jar 依进程/环境而变，`15` 为原文实测值）；未在本机复跑。

## 变体与关联

- 同类“下载接口读文件 + /proc 辅助”：[[web-generic-file-inclusion-download-proc-cmdline-config-credential-reuse]]（Spring Boot `zipDownload` 任意下载 → `/proc/self/cmdline` 定位配置文件 → 凭据复用登 SSH）。
- 相关：[[web-generic-file-inclusion-aspnet-filedownload-xff-base64-traversal]]、[[web-generic-file-inclusion-flask-sendfile-download-traversal]]（其它框架下载接口路径穿越）。
- 变体：`/proc/self/fd/N` 也可读被删的临时文件、日志 fd、socket/pipe（有权限时）；`/proc/self/maps` 找映射文件；`/proc/self/root/...` 换根读；容器里 `/proc/1/...` 看 init 进程。若接口禁 `self` 字样，可用 `/proc/thread-self/fd/N`、`/proc/<pid>/fd/N` 等。
- 边界：接口做了目录白名单/`realpath` 校验；容器未挂 `/proc` 或 `hidepid` 限制；Java 以类路径目录方式运行（无 jar fd）→ 改从 `/proc/self/maps`、`/proc/self/cwd` 找；Docker 容器无其它进程/无权限；只能读不能写时无法进一步利用。

## 检测与防御

- 检测：`fileName` 出现 `/etc/`、`/proc/`、`file://`、`..`；短时间大量 API 调用同一接口遍历 `fd/0..N`；响应体为二进制 ZIP/Java class（MIME 与文件名不符）；来自同一用户的 `/etc/passwd`、`/proc/self/cmdline` 访问。
- 防御：`fileName` 只接受 ID 并在服务端映射到固定目录内文件；用 `Path.normalize().startsWith(baseDir)` 校验（防穿越）；拒绝 `/proc`、`/etc` 等绝对路径；下载接口做鉴权与审计；容器只读挂载/最小权限；`java -jar` 改为不可直接读取 jar 的方案或隐藏依赖。
