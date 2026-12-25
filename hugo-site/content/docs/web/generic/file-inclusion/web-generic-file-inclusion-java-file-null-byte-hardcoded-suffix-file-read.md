---
id: web-generic-file-inclusion-java-file-null-byte-hardcoded-suffix-file-read
title: 低版本 Java File 类 0x00 截断绕过硬编码后缀与 exists 校验：拼接 taskID 的下载接口实现路径穿越任意文件下载
type: scenario
domain: web
path: web/generic/file-inclusion
technique: java-file-null-byte-truncation-hardcoded-suffix-file-read
tags:
- java
- file-read
- file-download
- null-byte
- path-truncation
- path-traversal
- jdk
- windows
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1235
  verified_at: '2026-12-14T08:29:10+08:00'
  notes: 已对照原文与全部15张图片核对；createCSVFile拼接硬编码后缀与exists校验、1.6截断/1.8 isInvalid实测、native pathToNTPath截断、上传侧checkFileName缓解均与原文一致；1.7.0_40边界为跨卡引用已注明出处
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-java-file-null-byte-hardcoded-suffix-file-read/
draft: false
kb_aliases:
- Java File 00 截断
- java.io.File 空字节截断
- NUL 路径截断
- 硬编码后缀 00 截断绕过
- taskID 路径穿越文件下载
---

## 一句话结论

在 Windows 上运行 Java 1.6 等 1.7.0_40 之前版本的应用中，`new File(固定目录 + 用户可控片段 + 硬编码后缀)` 的路径若在用户片段里注入 `\u0000`，Java 层字符串校验（后缀、`exists()` 之前的拼接逻辑）看到的仍是带后缀的完整字符串，而 native 层把路径转成以 0x0000 结尾的 WCHAR 时截断，`..` 穿越与硬编码后缀一起被丢弃，最终打开/下载的是 NUL 之前的穿越路径——硬编码后缀与 `exists()` 校验都无法阻止任意文件下载。

## 原理

- **开发者依赖的错误假设**：文件目录固定、`fileName = "base_task_" + taskID + ".csv"` 由服务端拼硬编码后缀，且下载前用 `file.exists()` 判断。直觉上即使 taskID 含 `..\`，拼接结果也会因 `.csv` 后缀指向不存在的文件而走"文件不存在"分支。
- **Java 字符串与 C 字符串的语义差**：Java 的 String 不以 `\u0000` 结束，`new File(...)` 的 path 成员完整保留 NUL 及其后字符；而 native 层把路径转成宽字符（WCHAR，以 0x0000 终止）时，NUL 之后的内容全部丢失。
- **低版本缺少 Java 层校验**：1.6 的 `File.createNewFile()` 在 `checkWrite()` 后直接 `fs.createFileExclusively(path)`，没有 `isInvalid()`；`File.exists()`、`FileInputStream` 等最终也走同一套 native 路径转换，NUL 截断在"校验"和"实际打开"两侧一致发生，因此 `exists()` 对截断后的目标返回 true，随后下载/读取的也是截断后的目标。
- **1.8 的修复**：`createNewFile()` 在操作前调用 `isInvalid()`——`path.indexOf('\u0000') < 0 ? CHECKED : INVALID`，含 NUL 直接抛 `IOException: Invalid file path`；`FileInputStream`/`FileOutputStream` 也间接调用，截断链失效。原文实测 1.6 可穿越、1.8 抛异常，未给出更细的修复小版本（相关场景另见 1.7.0_40 的边界说明）。
- **为什么 `getCanonicalPath()` 也挡不住**：1.6 下 `getCanonicalPath()` 归一化后返回的正是 NUL 之前的真实路径（如 `F:\test.sh`），说明截断发生在 canonical 化路径解析中，规范化并不能恢复被 NUL 隐藏的后缀。
- **前提是 Windows**：截断发生在 `WinNTFileSystem` 的 `pathToNTPath()`（Java String → WCHAR）与后续 `CreateFileW`；类 Unix 的 `UnixFileSystem` 实现不同，原文未验证。

## 触发条件

- 目标为 Windows 上的 Java Web 应用，运行时为 1.7.0_40 之前的低版本 JDK（原文实测 1.6 存在、1.8 已修复）。
- 存在文件下载/读取接口，把用户可控片段直接拼进 `new File(...)` 路径，并附加硬编码后缀、以 `exists()` 或类似判断作为防护。
- 攻击者能把 `\u0000` 注入参数（HTTP 参数中的 `%00` 或 multipart 中的原始 0x00；部分容器/WAF 会拦截，需要探测）。
- 目标文件对 Web 进程账户可读。

## 利用步骤

1. 定位拼接点：`new File(固定目录 + taskID + ".csv")`，随后 `exists()` 判断并 `downloadFile(response, file.getPath(), ...)`。
2. 构造 `taskID`：`\..\..\目标路径` + `\u0000`（如 `\..\..\test.sh%00`），NUL 必须位于服务端硬编码后缀之前。
3. 拼接后的路径形如 `F:\TEST\base_task_\..\..\test.sh\0.csv`；NUL 之后（含 `.csv`）在 native 层被丢弃，`..` 被解析，实际落点为 `F:\test.sh`。
4. 触发下载；`exists()` 对截断后的真实路径返回 true，接口把目标文件内容写回响应。
5. 若目标不是绝对可推断路径，调整 `..` 层级；结合报错/回显确认落点。
6. 注意上传场景差异：`MultipartFile.getOriginalFilename()` 在 commons-fileupload 中会经 `Streams.checkFileName()` 检查 `\u0000` 并抛 `InvalidFileNameException`，且 `CommonsMultipartFile` 默认只取最后一个路径分隔符后的文件名，上传拼接场景通常被这两层缓解；本手法主要适用于直接读参拼接的下载/读取接口。

## PoC

Java 1.6（Windows）最小验证，`F:\TEST` 为固定目录：

```java
byte[] bytes = {'\\', '.', '.', '\\', '.', '.', '\\', 't', 'e', 's', 't', '.', 's', 'h', '\0'};
String fileName = "file_" + new String(bytes) + ".txt";
File files = new File("F:\\TEST", fileName);
System.out.println(files.getAbsolutePath());   // F:\TEST\file_\..\..\test.sh□.txt
System.out.println(files.getCanonicalPath());  // F:\test.sh
files.createNewFile();                          // 实际创建/命中 F:\test.sh
```

同一代码在 1.8 下 `createNewFile()` 抛出 `java.io.IOException: Invalid file path`。

HTTP 层参数（容器/WAF 未拦截 NUL 时）：

```http
GET /createCSVFile?taskID=%5c..%5c..%5ctest.sh%00 HTTP/1.1
Host: target
```

服务端拼接 `base_task_` 前缀与 `.csv` 后缀后，NUL 截断仍使实际路径为 `F:\test.sh`。

## 变体与关联

- 同一 JDK 原语、不同场景：图片读取接口把用户可控完整路径 + 攻击者自加图片后缀做类型校验，NUL 让"校验后缀"与"实际打开"分叉，见 [[web-generic-file-inclusion-jsp-null-byte-jdk7-getuploadimage]]（JDK 1.7.0_40 前；该卡记录了更精确的修复边界）。
- 上传落盘变体：commons-fileupload `DiskFileItem` 的 NUL 文件名任意文件写入，见 [[web-java-deserialization-commons-fileupload-diskfileitem-nullbyte-arbitrary-file-write]]。
- 其他语言/平台：PHP 5.3 前的空字节截断包含（[[web-php-file-inclusion-null-byte-truncation-image-shell]]）；Windows NTFS 数据流 `::$DATA` 可绕过扩展名校验，属另一类思路。
- 边界：JDK 升级到含 `isInvalid()` 的版本、Linux 部署、或应用先对拼接结果做 `getCanonicalPath()` 前缀白名单校验时，本链不成立；原文仅实测 1.6 与 1.8 的 Windows 行为。

## 检测与防御

- **修复**：升级 JDK 到已包含 NUL 路径检查的版本；所有文件接口拒绝含 `\u0000` 的输入（Java 层显式 `indexOf('\u0000')` 检查）。
- **校验**：下载/读取接口改为按服务端 ID 映射文件，不做路径拼接；确需拼接时先 `getCanonicalPath()` 再校验是否位于允许目录下（注意在低版本上 canonical 化本身会被截断，必须与 NUL 拒绝配合）。
- **防护**：WAF/网关拦截 URL 参数与 multipart 文件名中的 `%00`/原始 0x00；上传组件保持 commons-fileupload 的 `checkFileName` 等校验开启。
- **检测**：下载接口参数出现 `%00`、`\u0000`、`..\`/`../` 与绝对路径特征；响应内容与声明的文件类型/后缀不符；同一来源对系统文件的批量下载尝试。
