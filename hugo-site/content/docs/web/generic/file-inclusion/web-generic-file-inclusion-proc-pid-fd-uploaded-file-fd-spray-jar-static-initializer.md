---
id: web-generic-file-inclusion-proc-pid-fd-uploaded-file-fd-spray-jar-static-initializer
title: LFI 借 /proc/<pid>/fd/<N> 引用进程已打开的上传文件：多文件字段重复上传喷洒 fd 号 + 猜 PID，使随机名上传的 JAR/载荷经静态初始化块把 LFI 变 RFI/RCE
type: scenario
domain: web
path: web/generic/file-inclusion
technique: lfi-proc-pid-fd-uploaded-file-fd-spray-jar-static-initializer
tags:
- lfi
- rfi
- file-inclusion
- procfs
- file-descriptor
- fd-spray
- file-upload
- jar
- static-initializer
- java
- python
- flask
- django
- linux
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1508
  verified_at: '2026-12-22T05:45:07+08:00'
  notes: 已对照原文核对：/proc/<pid>/fd 引用进程已打开的上传文件、多文件字段重复上传喷洒 fd 号、PID 按服务启动顺序可预测、请求体被访问时才处理并产生 fd（Flask/Django）、大文件(约1MB阈值)才落盘、JAR 内 static 初始化块执行；步骤/PoC 与原文一致。未验证点：未实际复现。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-proc-pid-fd-uploaded-file-fd-spray-jar-static-initializer/
draft: false
kb_aliases:
- LFI 变 RFI
- /proc/<pid>/fd 包含上传文件
- 文件描述符喷洒
- fd spray LFI
- 上传文件描述符包含
- JAR 静态初始化块 RCE
- 静态代码块 LFI
- proc pid fd LFI
---

## 一句话结论

当 Linux Web 应用存在可控文件包含/加载路径（LFI）但上传文件的落盘路径不可猜（GUID/随机名）时，可利用 `/proc/<pid>/fd/<N>` 指向进程已打开文件的特性：在上传请求里用多个文件字段/重复上传同一文件把 fd 号"喷洒"到连续可预测的小范围，并按服务启动顺序推测处理请求的进程 PID；只要请求处理程序访问了请求体/FILES 字典，上传文件的 fd 在请求处理期间保持打开，LFI 传入 `/proc/<pid>/fd/<N>` 即可让应用包含/加载上传内容（LFI→RFI）；在 Java 场景把带 `static {}` 静态初始化块的类打进 JAR 作为上传文件，应用加载该 JAR 的类时静态块执行，得到任意代码执行。

## 原理

- **LFI 与随机上传路径的矛盾**：典型 LFI 是 `include $_GET['method']` 一类不做校验的包含/加载参数——把带 PHP 代码的图片上传后包含即可执行。但很多框架把上传文件存成不可猜的名字（GUID 或其它随机标识）且不回显路径，直接包含上传文件行不通。
- **`/proc/<pid>/fd` 文件描述符**：Linux 中进程打开文件后，`/proc/<pid>/fd/` 下会出现指向该文件的符号链接 `/proc/<pid>/fd/<fd>`；通过该路径打开/包含即访问同一个已打开文件（不必知道它的真实路径）。因此攻击者不用猜上传文件的随机名，只需确定"哪个进程、哪个 fd"。
- **为什么 Web 上传会留下 fd**：框架处理上传/请求体时会把上传文件落到临时文件或磁盘并持有句柄。原文对 Flask、Django 测试后的结论是：并非 FILES 被缓慢加载，而是**请求体内容只有在被访问时才会处理**——请求处理程序一旦访问请求体数据 / `FILES` 字典，上传文件就被打开为 fd，并在**请求处理期间**保持打开（其它框架可能默认就填充）。
- **fd 号怎么定——重复上传喷洒**：一次请求里带多个同内容文件字段（原文正文称上传相同的九个文件，示例代码列出 `upload_file`、`upload_file2`…`upload_file8` 共 8 个字段；正文还提到提交 100 个上传文件时可能 fd 50 即指向上传文件），实测所有上传文件都会拿到打开的 fd。这样 fd 号落在连续小范围（原文举例：可能 fd 50 就是你的文件），再枚举少量 fd 候选即可命中。
- **PID 怎么猜**：PID 不随机化——服务在系统启动时按相近顺序启动、PID 顺序分配；攻击者可以在本地搭同环境观察 Web 服务/请求处理进程的 PID，从而大幅缩小要尝试的 PID 范围。
- **handler 约束**：
  - 需要访问请求体/FILES 的请求处理程序（Flask/Django 一访问请求体数据即填充 fd）。
  - 有的框架对同一 handler 不区分请求方法，上传不必限于非幂等动词（原文 Flask 演示即用 HTTP GET 携带文件）。
  - handler 需要触达"所有"上传文件：若业务 handler 期望某种类型（如 PDF），把 payload 文件与"合法文件"同时上传，两者都会被赋 fd。
  - 大文件才落盘：Flask 实测 <1MB 的文件被直接读进内存、不打开 fd，>1MB 才放磁盘；原文还提到找到了逐行处理整个文件的 handler，于是上传一个"巨大的、内含目标 JAR"的文件。
- **Java 载荷——静态初始化块**：Java 类的静态初始化块 `static { ... }` 在类被加载并初始化时执行。把下面这样的类打进 JAR：
  ```java
  public class LoadRunner {
      static {
          System.out.println("Load runner'ed");   // 类初始化时执行
      }
      public static void main(String[] args) {}
  }
  ```
  某些配置下的 Web 应用会加载 Web 服务器上的 JAR 并在其中搜索实现的 Java 类；当 LFI 让应用加载 `/proc/<pid>/fd/<N>` 指向的攻击者 JAR、类被初始化时，静态块即执行（把打印换成 Runtime.exec 等即可）。这就是把 LFI 变成 RFI 并执行任意代码的思路。文章对 Java 静态块的验证方式是：编译该类后在代码中加载它（截图未随文提供）。
- **为什么等价 RFI**：原 LFI 只能包含服务器已有本地文件；借上传落盘 + `/proc/<pid>/fd/<N>` 引用，攻击者把自己的内容变成目标进程能加载的文件，进而执行自己的代码。

## 触发条件

- 应用存在可控文件路径（LFI：`include`/加载/读取参数），能把 `/proc/<pid>/fd/<N>` 作为目标路径使用。
- 目标为 Linux（可访问 procfs）；Web 进程会打开上传文件（请求处理程序访问请求体/FILES 后 fd 保持到请求处理期间）。
- 上传文件名/路径随机不可猜（GUID 等），不能直接包含；需 fd 喷洒 + PID 猜测来引用。
- 上传文件大于框架的内存阈值（Flask 实测约 1MB）才会落盘并产生 fd。
- 存在访问请求体并处理上传文件的 handler；若业务期望特定类型，需同时上传"合法文件"+payload；请求方法不限于 POST。
- Java 载荷路线：应用具备"加载服务器上 JAR 并扫描类"的配置/功能（如插件/扩展加载器），且可通过 LFI 把该 JAR 路径传给它；类初始化时静态块执行。
- 攻击者能枚举/推测 PID 与 fd（PID 按启动顺序可预测；fd 经喷洒落在小范围）。

## 利用步骤

1. 确认 LFI 可控（如 PHP `include $_GET['method']`）与可用的上传入口（能控制 multipart 的文件字段）。
2. 一次请求重复上传同一个文件多次（多个文件字段，或重复多次请求）来喷洒 fd 号；同时确保文件 >1MB（填充或把 payload 嵌入大文件），保证落到磁盘、有 fd。
3. 让一个会访问请求体/FILES 的 handler 处理这些上传文件（fd 在其请求处理期间保持打开）；用本地同环境复现观察 `/proc/<pid>/fd/` 与 PID 分布（原文的 Flask demo 可用 `code.interact` 进 REPL 查看 request 上下文）。
4. 猜测/枚举 PID（服务启动顺序可预测；可在本地观测），并对每个候选 PID 扫描小范围 fd 号，把 `/proc/<pid>/fd/<N>` 作为 LFI 参数值（或同请求中的包含路径）。
   - 若 LFI 是 PHP 类包含，直接把含 payload 的字节（如 PHP 代码）读入执行；
   - 若目标是 Java：上传含 `static {}` 类的 JAR，在 handler 需要文件时与"合法文件"一起上传（都拿到 fd），让应用加载该 JAR，静态块执行。
5. 验证命中：LFI 响应/回显中出现上传文件内容；Java 场景看到静态块副作用（原文的 `Load runner'ed` 或换成命令执行回显/外带）。
6. 需要跨请求时注意 fd 只在请求处理期间打开：在窗口内完成引用，或挑长期持有文件的 handler/并发请求。

## PoC

原文演示用的最小 Flask 应用（用于在 handler 内确认上传文件在 `/proc/<pid>/fd` 下的 fd）：

```python
# -*- coding: utf-8 -*-
import os
from flask import Flask, request

UPLOAD_FOLDER = "/tmp"
app = Flask(__name__)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

@app.route("/", methods=["GET"])
def show_me_the_money():
    x = request
    import code
    code.interact(local=locals())   # 调试：在请求上下文的 REPL 里 inspect request / 查 /proc/<pid>/fd

if __name__ == "__main__":
    app.run()
```

```python
# 一次请求上传 9 个同内容文件字段喷洒 fd（按原文 upload_file/upload_file2..8 示例略作扩展，用 requests.get + files 上传）
import requests

files = {("upload_file" if i == 0 else "upload_file%d" % i): open("/tmp/hullo", "rb") for i in range(9)}
requests.get("http://127.0.0.1:5000/", files=files)
```

```text
# 在 handler 进程里查看 fd（或经 LFI 读）
ls -l /proc/<pid>/fd/            # 多个 fd 指向上传的临时文件
GET /sth.php?method=/proc/<pid>/fd/<N>
```

```java
// 上传 JAR 中的类：类被加载初始化时执行 static 块
public class LoadRunner {
    static {
        System.out.println("Load runner'ed");
    }
    public static void main(String[] args) {}
}
```

## 变体与关联

- **上传临时文件包含的其他路径**：PHP 常见做法是靠响应回显临时路径后 base64 相对路径包含，见 [[web-php-file-inclusion-base64-path-param-traversal-upload-temp-include-rce]]；本卡在路径不可猜时改用 `/proc/<pid>/fd` 代替猜路径。
- **/proc fd 的其它用法**：Nginx 大请求体临时文件经 `/proc/<pid>/fd` + LD_PRELOAD，见 [[web-php-file-inclusion-nginx-body-tempfd-proc-fd-ld-preload-rce]]；PHP 先 `fopen` 未关闭后经 `/dev/fd` 读，见 [[web-php-file-inclusion-proc-self-fd-open-handle-read]]；Spring Boot 任意文件读经 `/proc/self/fd` 取正在运行的 fat jar，见 [[web-generic-file-inclusion-springboot-filedownload-proc-self-fd-jar-read]]；fastjson 经 `/proc/self/fd` 加载 Tomcat multipart 临时文件里的 jar，见 [[web-java-deser-fastjson-fd-jar-no-egress-rce]]。
- **Java 类加载/静态块相关**：[[web-java-classloader-forname-initialize-static-block-exec]]（`Class.forName` 触发静态块的基础原语）、[[web-java-classloader-urlclassloader-addurl-uploaded-jar-deser-rce]]（上传 JAR + URLClassLoader.addURL）；本卡的不同点是靠 LFI 路径指向 fd 引用已上传 JAR。
- **减小路径不确定性**：上传响应回显路径、相对路径/base64 包含、`/proc/self/environ`、session 文件包含等；fd 喷洒是“路径完全不可见”时的兜底思路。
- **语言差异**：PHP 的 `include` 直接执行内容；Java 需要应用存在加载 JAR 并扫描类的入口；Python/Flask 等有 FILES 字典的框架先按 handler 是否访问请求体决定 fd 是否出现。

## 检测与防御

- **检测**：访问日志/POST 参数中出现 `/proc/<数字>/fd/<数字>` 或 `/proc/self/fd` 的包含请求；单请求带大量相同文件字段的 multipart 上传；上传临时目录、进程 fd 数、JAR 加载/扫描日志异常；短时间内遍历多个 PID/fd 的 `/proc` 访问。
- **防御**：修复 LFI（白名单、realpath 前缀校验，不允许 `/proc` 路径进入 include/加载器）；PHP 可用 `open_basedir` 把 `/proc` 排除在允许范围外；上传文件尽快关闭句柄/移出可包含目录；不把用户可控路径交给 JAR/类加载器；WAF 拦截 `/proc/` 路径；容器侧用 hidepid、seccomp 限制 procfs 枚举。
- **检测面补充**：上传 handler 访问请求体时产生的临时文件路径/句柄生命周期应受控，避免在请求处理期间暴露可被包含的 fd。
