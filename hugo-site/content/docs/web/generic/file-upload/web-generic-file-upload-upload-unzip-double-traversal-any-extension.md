---
id: web-generic-file-upload-upload-unzip-double-traversal-any-extension
title: 上传文件名穿越 + 自实现解压 entry 名穿越组合：绕过 .zip 后缀限制向任意路径写任意后缀文件
type: scenario
domain: web
path: web/generic/file-upload
technique: upload-filename-traversal-plus-unzip-entry-traversal-arbitrary-write
tags:
- java
- file-upload
- zip-slip
- path-traversal
- arbitrary-file-write
- unzip
- zipinputstream
- spring
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1103
  verified_at: '2026-12-13T02:03:02+08:00'
  notes: 已对照原文与图片1-3核对：上传落盘为/tmp拼接originalFilename且只校验.zip后缀，解压用new File(destDir,entryName)且父目录mkdirs，双接口组合描述与源码一致；命令行unzip跳过../的差异亦相符；PoC未在本机执行
url: /docs/web/generic/file-upload/web-generic-file-upload-upload-unzip-double-traversal-any-extension/
draft: false
kb_aliases:
- 双接口任意文件写入
- 上传名穿越配合解压穿越
- ZipEntry.getName 穿越
- 后缀固定 .zip 的上传绕过
- new File(destDir, entryName) 路径穿越
- 自实现解压 zip-slip
---

## 一句话结论

当应用同时提供“上传接口（把 `/tmp/` 与 originalFilename 直接拼接落盘，但强制 `.zip` 后缀）”和“解压接口（用 `new File(destDir, entry.getName())` 拼接解压路径、不做规范化校验）”时，两个接口各自可穿越：上传侧可用文件名 `../` 把 zip 写到任意目录，解压侧可用 zip 条目名 `../` 把任意后缀、任意内容的文件写到任意路径并自动创建父目录——合起来就是不受后缀限制的任意文件写入，足以投放 YAML 配置、class 文件或其它可执行载荷。

## 原理

- **上传侧路径穿越**：Spring `MultipartFile.transferTo()` 的落点若是 `new File("/tmp/" + file.getOriginalFilename())`，originalFilename 由客户端完全控制，`../../opt/resources/exp.zip` 经文件系统解析后离开 `/tmp`。该接口通常还会用 `endsWith(".zip")` 限制后缀，但校验只看后缀、不看路径，所以只能写 `.zip` 文件——单看上传接口危害有限。
- **解压侧 Zip Slip**：自实现的解压循环 `ZipInputStream.getNextEntry()` 后直接 `new File(destDir, entry.getName())`，没有把结果规范化（`getCanonicalPath`）再与 `destDir` 比较。zip 条目名可以写成 `../../opt/resources/exp.yaml`：Linux 文件系统解析 `..` 后写入落在解压目录之外。`entry.isDirectory()` 走 `mkdirs()`，文件条目先 `newFile.getParentFile().mkdirs()` 再 `Files.copy`，因此目标父目录不存在也会被自动创建、后缀完全不受限制。
- **为什么组合起来危害升级**：上传接口把攻击者限制在“只能落 `.zip`”，解压接口则把这个 zip 的内容原样展开到任意位置、任意扩展名——第二层把第一层的限制完全还原。攻击者不需要 web 根可写，只要进程对目标目录有写权限，就能投放业务会读取的配置（如 SnakeYAML 配置）、JDK 类路径下的 class、计划任务或其它二次利用点的输入文件。
- **与命令行 `unzip` 的差异**：`unzip` 命令会提示 `warning: skipped "../" path component(s)` 并跳过穿越条目，所以“本机用 unzip 试没问题”不能证明服务端实现安全；GNU tar 等工具也各有过滤策略，必须看应用实际使用的解压代码。
- **回显可当路径 oracle**：上传成功时返回 `destinationFile.getAbsolutePath()`，失败时把 `IOException.getMessage()` 拼进响应；向 `../../<猜测目录>/x.zip` 上传可据此判断目录是否存在/可写，用于定位 JDK 目录、Web 根等后续落地位置。

## 触发条件

- 存在文件上传接口，落盘路径由“固定前缀 + 客户端文件名”拼接，未对文件名做 `../`、绝对路径、分隔符清洗（或仅校验后缀）。
- 应用自带解压功能，使用 `ZipEntry.getName()` 拼接目标路径，未做规范化与边界校验，且进程对目标目录有写权限。
- 上传与解压接口可被攻击者分别调用（同一用户/匿名均可）。
- 二次利用点要求能读到被写入的文件（配置加载、类加载、模板/脚本解析等）。

## 利用步骤

1. 确认上传接口：提交含 `.zip` 后缀的文件名（如 `a.zip`），观察回显中的绝对路径，确认落点是“前缀 + 原始文件名”。
2. 用文件名穿越把 zip 投放到目标目录，或仅投放到默认目录供解压接口读取：`filename="../../opt/resources/exp.zip"`（后缀仍须 `.zip`）。
3. 构造恶意 zip：条目名写成相对解压目录的穿越路径，内容为任意后缀载荷，例如 `../../opt/resources/exp.yaml`。
4. 调用解压接口（上传的文件名作为参数），触发 `entry.getName()` 穿越；确认父目录被 `mkdirs()` 创建、文件落在目标位置。
5. 触发读取该文件的业务逻辑（YAML 解析、类加载、模板渲染等）完成二次利用；也可用于覆盖配置/计划任务。

## PoC

```python
import zipfile, requests

# 1) 恶意 zip：条目名穿越到解压目录之外，后缀任意
with zipfile.ZipFile("exp.zip", "w") as z:
    # 也可直接用 zipfile.ZipInfo("../...") 控制条目名
    z.writestr("../opt/resources/exp.yaml", "payload-content")

# 2) 上传：originalFilename 自带穿越（后缀必须 .zip），落盘到 /tmp 之外
requests.post("http://target/upload",
              files={"file": ("../../opt/resources/exp.zip", open("exp.zip", "rb"))})

# 3) 解压：本地实现为 new File("/tmp/unzipped/", entryName)，条目 ../../ 穿越到 /opt/resources/
requests.get("http://target/unzip", params={"filename": "exp.zip"})
```

说明：本例中上传侧只用于把 zip 放到 `/tmp`（文件名传 `exp.zip` 即可）；真正实现“任意后缀、任意路径”的是解压侧条目名。若目标解压目录固定、上传目录也不可控，仍可用条目名中的绝对路径（`/opt/resources/exp.yaml`，取决于 `new File(parent, child)` 对绝对 child 的处理）或足够多 `../` 穿越。PoC 未在本机执行。

## 变体与关联

- **只用一个接口的变体**：上传接口自身若允许 `../` 且不限制后缀，直接就是任意写；解压接口若用 `zipfile.extractall`/`os.path.join` 等朴素实现，同样是 Zip Slip。
- **写入位置变体**：Web 根写 webshell、Spring Boot 外部配置目录写 `application.yml`、JRE/应用类路径写 class/jar、`/etc` 下写计划任务/配置。
- **关联**：通用 Zip Slip 写入 Web 根见 [[web-generic-file-upload-zip-slip-webshell-write]]；本卡的增量是“上传后缀限制 + 自实现解压”的双接口组合与任意后缀落地。后续链路见 [[web-java-deser-snakeyaml-tag-directive-local-tag-jndi-bypass]]（投放 YAML 配置）与 [[web-java-deser-snakeyaml-jre-classes-custom-tag-mapping-setter]]（投放 class 到 JDK 引导类路径）。
- **边界**：解压代码做了 canonical 路径前缀校验、上传接口对文件名做 basename/白名单、或进程对目标目录只读时链断。

## 检测与防御

- 检测：上传文件名含 `../`、`..\\`、绝对路径、NUL 或分隔符；解压条目名含 `..`/绝对路径/盘符；解压目录之外出现新文件、父目录被自动创建；上传接口回显绝对路径的行为本身也是信息泄露点。
- 防御：上传落盘使用服务端生成的文件名（UUID），不接受客户端文件名中的路径成分；解压前对每个条目 `getCanonicalFile()` 并校验以 `destDir` 为前缀，拒绝绝对路径、`..` 与符号链接；先解压到隔离临时目录再按白名单移动；上传与解压接口分离权限，服务进程最小写权限。
