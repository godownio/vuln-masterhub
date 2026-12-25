---
id: web-java-deserialization-wicket-diskfileitem-readobject-file-write
title: Apache Wicket DiskFileItem 反序列化写文件：readObject→getOutputStream→getTempFile 把 cachedContent 写入已知目录的 upload_<UID>_<id>.tmp（文件名不可控）
type: scenario
domain: web
path: web/java/deserialization
technique: wicket-diskfileitem-readobject-file-write
tags:
- java
- deserialization
- gadget
- wicket
- diskfileitem
- arbitrary-file-write
- deferredfileoutputstream
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1036
  verified_at: '2026-12-10T08:57:16+08:00'
  notes: 已对照原文核对：readObject→getOutputStream→DeferredFileOutputStream.thresholdReached→getTempFile 调用链、upload_<UID>_<id>.tmp 命名与 PoC（反射设 dfos/cachedContent）均与原文及图02/03一致；dedup 次候选 commons-fileupload DiskFileItem 卡为 related，包名/截断方式/文件名可控性差异已在卡内说明，独立成卡成立；未验证：未实际编译运行 PoC
url: /docs/web/java/deserialization/web-java-deserialization-wicket-diskfileitem-readobject-file-write/
draft: false
kb_aliases:
- org.apache.wicket.util.upload.DiskFileItem
- Wicket DiskFileItem 反序列化
- Wicket 任意文件写 gadget
- ysoserial Wicket1
- DeferredFileOutputStream thresholdReached 写文件
- upload_UID_id.tmp
---

## 一句话结论

Apache Wicket 自带的 `org.apache.wicket.util.upload.DiskFileItem`（Commons FileUpload 代码的 fork）实现了 `readObject`：反序列化时它会 `getOutputStream()`，通过 `DeferredFileOutputStream` 的文件工厂调用 `getTempFile()`，在 `repository` 字段指定的目录下用固定模板 `upload_<UID>_<uniqueId>.tmp` 创建文件，随后把 `cachedContent` 字节写入——把 `repository` 指向目标可写目录、`cachedContent` 填入恶意内容并序列化投递到任意 Java 原生反序列化入口，即可在目标上写文件；限制是必须知道目标一个有效可写物理路径，且写入文件名自动生成、不可控。

## 原理

- **触发点 `readObject`**：Wicket 的 `DiskFileItem.readObject(ObjectInputStream in)` 先 `defaultReadObject()`，随后 `OutputStream output = this.getOutputStream()`；若 `cachedContent != null` 则 `output.write(cachedContent)`，否则从 `dfosFile` 复制后删除原文件。也就是说内容写入发生在**反序列化阶段**，不需要业务代码再调用任何方法。
- **输出流构造 `getOutputStream`**：`dfos == null` 时创建 `DeferredFileOutputStream(sizeThreshold, FileFactory(){ createFile() → DiskFileItem.this.getTempFile() })`；`sizeThreshold` 决定何时从内存缓冲落盘，`FileFactory` 把落盘文件路径交给 `getTempFile()`。
- **目标路径 `getTempFile`**：`File tempDir = this.repository`（为 null 时退回 `java.io.tmpdir`），文件名 `"upload_" + UID + "_" + getUniqueId() + ".tmp"`，循环 `createNewFile()` 直到成功。`repository` 是序列化字段，攻击者可在构造 payload 时设置，因此写入目录可控、文件名不可控。
- **落盘 `thresholdReached`**：`ThresholdingOutputStream.write` 先 `checkThreshold(b.length)`，当 `written + len > threshold`（阈值/已写计数同样在序列化字段中可控）调用 `thresholdReached()`；`DeferredFileOutputStream.thresholdReached` 取 `memoryOutputStream.toByteArray()`，用 `FileFactory.createFile()`（即 `getTempFile`）作为 `outputFile`，`new FileOutputStream(outputFile).write(data)` 把内容写盘，并切换输出流。
- **为什么成立**：`readObject` 把“反序列化对象”当“文件上传会话恢复”处理，`repository`/`sizeThreshold`/`cachedContent` 全部来自序列化流且无校验；`write` 的阈值判断使落盘路径可达，`createNewFile` 循环保证覆盖不存在的新文件名。
- **限制**：文件名为自动生成的 `upload_*.tmp`（不可控），Web 容器通常不会把 `.tmp` 当脚本解析；需要事先知道目标的一个可写物理目录（如应用上传目录、临时目录、已知绝对路径）；内容长度/阈值需让 `thresholdReached` 触发（阈值设为 0 或小于内容长度即可）。
- **与 Commons FileUpload 同类 gadget 的区别**：Commons `org.apache.commons.fileupload.disk.DiskFileItem` 链常用 `\u0000` 截断 `repository` 把随机文件名拼到目标文件名之后（ysoserial FileUpload1，依赖老 JDK）；Wicket 这条 gadget 类是另一套包名（`org.apache.wicket.util.upload` / `org.apache.wicket.util.io`），本文 PoC 不做空字节截断，直接利用 `repository` 目录 + 自生成文件名落盘，环境依赖更少（不依赖 JDK 对 NUL 的宽松处理）。

## 触发条件

- 目标 classpath 含 Apache Wicket（`wicket-util` 的 `org.apache.wicket.util.upload.DiskFileItem` 可反序列化）；存在不受类过滤的 Java 原生反序列化入口（或能直接反序列化攻击者构造的对象流）。
- 攻击者知道目标一个存在且可写的物理目录路径（作为 `repository`），目标进程对该目录有写权限。
- 写入文件名不可控（`upload_<UID>_<uniqueId>.tmp`），适用于写配置文件/缓存/临时目录载荷等场景，或配合后续包含/重命名链。
- 构造 payload 需要能按序列化字段布局设置 `repository`、`sizeThreshold`、`cachedContent`（可用反射/手工构造流，本文 PoC 用反射 + 序列化）。

## 利用步骤

1. 构造 `DiskFileItem`：`new DiskFileItem("", "", false, "", 0, repository, null)`，其中 `repository` 为目标可写目录（`File`）。
2. 构造 `DeferredFileOutputStream`（阈值设为 0，使 `write` 立即触发 `thresholdReached`）并反射写入 `DiskFileItem.dfos`。
3. 反射设置 `DiskFileItem.cachedContent` 为要写入的字节（文章用 `"test"`；实际利用可放任意内容）。
4. `ObjectOutputStream.writeObject(diskFileItem)` 生成序列化 payload；投递到目标反序列化入口（或本地复现时直接 `ObjectInputStream.readObject()`）。
5. 反序列化触发 `readObject → getOutputStream → getTempFile → thresholdReached`，在 `repository` 目录写出 `upload_<UID>_<id>.tmp`，内容为 `cachedContent`。
6. 验证目标目录出现该文件且内容正确；按后续利用需要处理文件名不可控的限制。

## PoC

```java
// 文章 PoC 的最小结构（依赖 wicket-util；Reflections 可用等价反射替代）
byte[] data = "test".getBytes();
File repository = new File("C:\\Users\\test\\Desktop\\a");
DiskFileItem diskFileItem = new DiskFileItem("", "", false, "", 0, repository, null);
DeferredFileOutputStream dfos = new DeferredFileOutputStream(0, repository);

Reflections.setFieldValue(diskFileItem, "dfos", dfos);
Reflections.setFieldValue(diskFileItem, "cachedContent", data);

ObjectOutputStream oos = new ObjectOutputStream(new FileOutputStream("unser.bin"));
oos.writeObject(diskFileItem);
oos.close();
new ObjectInputStream(new FileInputStream("unser.bin")).readObject();
```

```text
实测结果（文章截图）：目标目录出现
upload_ef4aa2ed_d5fe_4a6e_92aa_7398225fcc50_64900563.tmp，内容为 "test"；
getTempFile 逻辑：new File(tempDir, "upload_" + UID + "_" + getUniqueId() + ".tmp") 循环 createNewFile()。
```

## 变体与关联

- 关联：[[web-java-deserialization-commons-fileupload-diskfileitem-nullbyte-arbitrary-file-write]] 是 Commons FileUpload 原生 `DiskFileItem` 的同类 gadget（`\u0000` 截断 tempDir、ysoserial FileUpload1、WebLogic T3 投递）；本卡是 Wicket fork 的同类 readObject 写文件链，包名/构造方式/环境依赖不同、文件名不可控。
- 变体：`repository` 可用相对路径/绝对路径/临时目录；`sizeThreshold` 与 `written` 控制是否落盘；内容可放 JSP/配置/计划任务文件（能否利用取决于文件名与容器解析规则）；也可先写临时文件再结合重命名/包含漏洞。
- 关联：其他「反序列化 gadget 写文件」链见 AspectJWeaver StoreableCachingMap、BAVE PojoNode 等（web/java/deserialization 目录）。
- 边界：文件名不可控是主要限制；目标目录未知/不可写、类过滤（ObjectInputFilter 拒绝 DiskFileItem）、或 Wicket 版本移除该可序列化上传工具类时失效。

## 检测与防御

- 检测：反序列化流中出现 `org.apache.wicket.util.upload.DiskFileItem` 类描述符与 `cachedContent`/`repository` 字段；目标目录出现 `upload_<UUID>_<数字>.tmp` 等异常临时文件；`DeferredFileOutputStream`/`ThresholdingOutputStream` 在反序列化线程中的文件创建与写入。
- 防御：在反序列化入口启用类白名单（ObjectInputFilter / 组件自带过滤），禁止 `DiskFileItem` 等上传工具类；升级/移除不必要的 `wicket-util` 可序列化上传组件；限制 Web 进程可写目录并监控临时目录新增文件；反序列化数据不要来自不可信输入。
