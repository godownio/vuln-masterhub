---
id: code-analysis-reverse-windows-cobaltstrike-sleeve-resource-decrypt-plaintext-load
title: Cobalt Strike 4.x sleeve 资源解密与 SleevedResource 补丁：用 cobaltstrike.auth 密钥解出明文 beacon.dll 并让客户端直接加载，便于修改测试
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: cobaltstrike-sleeve-resource-decrypt-plaintext-load
tags:
- cobalt-strike
- windows
- reverse
- sleeve
- resource-decrypt
- beacon
- av-evasion
- java-class-patch
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-18'
updated: '2026-11-18'
affected_versions: Cobalt Strike 4.x（原文：从 CS 4.x 开始对 beacon 等资源加密，测试版本 4.1）
verification:
  verified_by: verifier-V940
  verified_at: '2026-11-18T01:06:28+08:00'
  notes: 已对照原文全文及9张图核对：图1 SleevedResource.Setup 读取 resources/cobaltstrike.auth 并 registerKey、_readResource 用 strrep(resources/->sleeve/) 后 decrypt；图2 为注释 decrypt 直接 return resource 的补丁。卡内解密 PoC 的 27 字节密钥数组、Setup/readResource 流程与原文代码一致（省略了未用的 toByteArray 读取工具函数，不影响）。'从 CS 4.x 开始资源加密、测试版本 4.1' 为原文明确表述，affected_versions 与之一致。与既有 stageless artifact 4 字节 XOR 卡、post-ex sleeve DLL 卡非同一链，dedup 候选均不同链。未实际编译运行。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-cobaltstrike-sleeve-resource-decrypt-plaintext-load/
draft: false
kb_aliases:
- CS sleeve 解密
- SleevedResource 解密
- beacon.dll 解密
- cobaltstrike.auth 密钥
- 修改 SleevedResource.class
- CS 4.x 资源加密
---

## 一句话结论

从 Cobalt Strike 4.x 开始，`sleeve/` 下的 `beacon.dll`/`beacon.x64.dll` 等资源被 `common.SleevedResource` 用 `SleeveSecurity` 加密，密钥存放在 `resources/cobaltstrike.auth`；调用 `SleevedResource.Setup(authBytes)` 注册密钥后，`readResource("...")` 即可把 `resources/` 映射到 `sleeve/` 并解密出原始 DLL。把客户端 jar 中 `common/SleevedResource.class` 的 `_readResource` 里 `return this.data.decrypt(resource);` 注释掉、改为直接 `return resource;`，再把解密后的明文 DLL 放进 `sleeve/`，客户端就会加载未加密的 beacon，方便对修改后的 DLL 做快速替换测试（如内存免杀调试）。

## 原理

- **资源加密**：CS 4.x 客户端把功能代码（`beacon.dll`、`beacon.x64.dll` 等）放在 `sleeve` 文件夹，启动时由 `SleevedResource` 读取并解密；加密密钥不写死在代码里，而是通过 `SleevedResource.Setup(byte[] auth)` 传入，`Setup` 读取 `resources/cobaltstrike.auth`（`CommonUtils.readResource("resources/cobaltstrike.auth")`）并 `new SleeveSecurity().registerKey(auth)`。
- **读取流程**：`readResource(s)` 委托给单例的 `_readResource(s)`；后者先 `CommonUtils.strrep(s, "resources/", "sleeve/")` 把资源路径映射到 sleeve 目录，读取字节，若长度大于 0 则 `this.data.decrypt(resource)` 解密返回。理解这段即可离线解密：自己写一个 Java 主类，调用同样的 `Setup`（传入从客户端提取的 auth 字节或文章给出的密钥数组）后遍历 `sleeve` 文件并 `readResource`，把返回值保存为 `sleevedecrypt/<原名>`。
- **为什么可以改成明文加载**：客户端后续逻辑只消费 `readResource` 的返回字节，并不校验返回内容是否经过解密；把 `_readResource` 中的 `decrypt` 调用注释掉、直接返回文件内容后，只要 `sleeve/` 里放的是解密后的原始 DLL，客户端行为与加密资源完全一致。这样修改 beacon.dll 后无需每次重新加密打包，直接替换 sleeve 里的明文文件即可测试。
- **边界**：该手法针对 CS 4.x 的客户端资源格式（原文测试 4.1）；不同版本/构建的 auth 密钥或路径映射可能变化；只适用于自己持有授权的客户端环境做 beacon 修改与测试。

## 触发条件

- 拥有 Cobalt Strike 4.x 客户端（原文 4.1）及其 `sleeve` 与 `resources/cobaltstrike.auth` 资源，具备 Java 运行/编译环境。
- 需要反复修改 `beacon.dll`/`beacon.x64.dll` 并快速验证（例如做 AV 内存查杀绕过测试）。
- 可修改客户端 jar 中的 `common/SleevedResource.class`（解包、javac 重编译、替换）。

## 利用步骤

1. 解包 CS 客户端 jar，确认 `common/SleevedResource.class` 与 `sleeve/` 资源存在。
2. 写解密程序：获取密钥字节（可从 `resources/cobaltstrike.auth` 读取，或使用文章中给出的 27 字节密钥数组），调用 `SleevedResource.Setup(key)`，再遍历 `sleeve` 目录，对每个文件 `readResource("resources/" + 文件名)` 并写入 `sleevedecrypt/`。
3. 核对输出：应得到原始 `beacon.dll`/`beacon.x64.dll`（可被 PE 工具识别、可载入内存测试）。
4. 修改 `SleevedResource.class` 源码：在 `_readResource` 中把 `//return this.data.decrypt(resource);` 保留注释，并加 `return resource;`，使客户端直接返回 sleeve 文件内容。
5. 用 `javac` 重新编译该类，替换 jar 内原 class；把解密后的明文 DLL 放进 `sleeve/`（或按客户端资源布局替换）。
6. 启动并生成 payload 验证客户端功能正常；之后修改 beacon.dll、直接替换 sleeve 文件即可快速测试（配合 Beyond Compare 对比原始 DLL 与生成 payload 的差异）。

## PoC

离线解密主程序（结构按原文代码，注释与来源信息已去除）：

```java
package csdecrypt;
import common.SleevedResource;
import java.io.*;

public class Main {
    public static void saveFile(String filename, byte[] data) throws Exception {
        if (data != null) {
            File file = new File(filename);
            if (file.exists()) file.delete();
            FileOutputStream fos = new FileOutputStream(file);
            fos.write(data, 0, data.length);
            fos.flush(); fos.close();
        }
    }

    public static void main(String[] args) throws Exception {
        // 原文给出的 27 字节密钥；也可从 resources/cobaltstrike.auth 读取
        byte[] key = new byte[]{1, -55, -61, 127, 102, 0, 0, 0, 100, 1, 0, 27, -27, -66, 82, -58,
                37, 92, 51, 85, -114, -118, 28, -74, 103, -53, 6};
        SleevedResource.Setup(key);
        File dir = new File("sleeve");
        for (File f : dir.listFiles()) {
            if (!f.isDirectory()) {
                byte[] data = SleevedResource.readResource(f.getPath());
                saveFile("sleevedecrypt" + File.separator + f.getName(), data);
            }
        }
    }
}
```

破解后的加载逻辑（`common/SleevedResource`）：

```java
private byte[] _readResource(final String s) {
    final byte[] resource = CommonUtils.readResource(CommonUtils.strrep(s, "resources/", "sleeve/"));
    if (resource.length > 0) {
        System.currentTimeMillis();
        // return this.data.decrypt(resource);   // 关闭解密
        return resource;                          // 直接加载明文
    }
    return null;
}
```

## 变体与关联

- **用途变体**：解密出的原始 DLL 可用于与生成 payload 做二进制 diff（定位 profile 注入的垃圾字符串/特征），或修改代码后快速替换测试；参见 [[pentest-c2-cs-stage-cleanup-obfuscate-memory-evasion]]、[[pentest-c2-cs-stage-strrep-yara-string-evasion]]。
- **CS 产物逆向**：stageless artifact 的 big Loader 另有 4 字节 XOR 加密 beacon 的机制，与本卡的 sleeve 资源加密不同，见 [[code-analysis-reverse-windows-cobaltstrike-stageless-artifact-patch-header-xor-beacon]]。
- **边界**：CS 版本升级可能更改资源加密/密钥分发；对非授权版本不要使用；替换 class 后需确认签名/哈希校验（如有）不会阻止启动。

## 检测与防御

- **检测**：客户端 jar 中 `common/SleevedResource.class` 哈希与官方版本不一致；磁盘上 `sleeve/` 出现明文 PE（`MZ...`）或 `sleevedecrypt/` 输出目录；客户端从非标准/修改过的 jar 启动。
- **防御**：保持 CS 客户端完整性与版本校验（jar 签名/哈希基线）；对授权渗透环境做资产盘点，发现被改动的客户端与明文 beacon 资源时排查是否在测试免杀载荷；EDR 侧关注修改后 beacon 的内存特征而非依赖文件哈希。
