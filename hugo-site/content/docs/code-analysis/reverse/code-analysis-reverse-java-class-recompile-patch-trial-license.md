---
id: code-analysis-reverse-java-class-recompile-patch-trial-license
title: Java 字节码补丁去除商业 C2 工具试用版的 EICAR 注入：JD-GUI 定位 License.isTrial → JAD 反编译 → 改 return true → javac 重编译 → 替换 jar 内 class
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: java-class-recompile-patch-trial-license
tags:
- java
- bytecode
- patch
- reverse
- jad
- javac
- license
- trial
- c2
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1470
  verified_at: '2026-12-21T13:27:10+08:00'
  notes: 已对照原文及 img01-04 核对：License.isTrial 改 return true、JAD 反编译→javac -classpath 重编译→替换 jar 内 class、encode 跳过 XOR.BIN、按报错串修单 egress 限制、客户端/服务端 jar 都要替换均与原文一致；原文商业 C2 工具名已匿名为「某商业 C2 工具」，涉产品标识的 Preferences 键名改 <tool>.start.int，含产品名的关联 id 已移除；原文未给受影响版本，未设 affected_versions。
url: /docs/code-analysis/reverse/code-analysis-reverse-java-class-recompile-patch-trial-license/
draft: false
kb_aliases:
- Java class 反编译 重编译 替换 jar
- isTrial 返回 true 补丁
- JAD javac 重编译 class
- 试用版 EICAR 注入 去除
- X-Malware EICAR Malleable C2 头
- JD-GUI 定位 License.isTrial
- Java 字节码补丁 bypass 试用限制
---

## 一句话结论

某商业 C2 工具的 Java 客户端（单 jar、未混淆）在试用模式下 `common.License.isTrial()` 为真时，会向 Malleable C2 Profile 的 `.http-get.server` / `.http-post.server` / `.http-stager.server` 注入 `X-Malware: X50!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*` 头，并把同一 EICAR 串 append 到 `.stage.transform-x86/x64`、把 `.hijack_remote_thread` 置 false——这就是破解版 C2 流量被 IDS 拦截的「后门」；用 JD-GUI 定位到 `common.License.isTrial()` 后，把 class 取出用 JAD 反编译成 Java、将 `isTrial` 的返回值改为 `true`，`javac` 重编译并替换 jar 内同名 class，即可伪装正式版去掉该注入；同理还需 patch `encode` 以跳过试用版缺失的 XOR.BIN 编码步骤，单 egress beacon 的端口限制也可搜索报错字符串后照法修改。

## 原理

- **Java 客户端 = 未混淆字节码**：jar 内是可直接反编译的 class，JD-GUI 能浏览包结构（aggressor、beacon、c2profile、common、console、dialog、dns、encoders、license、phish、pref、socks、ssl 等）并搜索方法名/字符串。
- **试用版判定**：截图里 `common.License` 有 `getTimeSinceStart()`（读 Preferences 中 `<tool>.start.int`（键名含产品标识，已匿名化），用 `(today - start) / 0x5265c00L`——86400000ms 一天的毫秒数——算天数）、`checkLicenseGUI()`、`checkLicenseConsole()`、`isTrial()`；`isTrial()` 返回 boolean，改 `return true;` 即被当正式版。
- **试用版的 EICAR 注入（「后门」）**：`if (License.isTrial())` 分支里对 c2profile 做 5 处 addCommand（3 个 `!header` + 2 个 `append`），内容都是 EICAR 测试串（`X50!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`），并打印 "Added EICAR string to Malleable C2 profile."、设 `.hijack_remote_thread=false`。EICAR 是杀软测试用的特征串，出现在 HTTP 头/stage 中会让 IDS/AV 直接命中 → 试用/破解版通信被拦。
- **单 egress 限制**：New Listener 弹框 "You may only define one egress Beacon per team server… put multiple Beacon HTTP/DNS listeners on one server"，是客户端/服务端代码对同类通道只允许一个端口的硬限制，搜索该报错字符串即可定位逻辑修改。
- **XOR.BIN 缺失**：试用版缺 XOR.BIN（payload 编码用）；只改 `isTrial` 后 `encode` 会因找不到该文件失败，需把 `encode` 里的编码步骤跳过。
- **两种 patch 思路**：javassist 直接改字节码；或 JAD 反编译 → 改 Java 源码 → javac 重编译 → 覆盖 jar 内 class（原文用后者）。之所以可行：jar 只是 zip，class 未做签名完整性校验；注意 `javac -classpath` 需带上原 jar 以便找依赖类。

## 触发条件

- 目标是 Java 打包的工具/客户端，class 未混淆或易反编译（JD-GUI 可读）；
- 存在基于方法返回值的 license/试用判定（`isTrial()` 之类），且功能限制在同一 jar 的代码里可搜索定位；
- 本机装有 JD-GUI、JAD（或 CFR/FernFlower）、与 class 主次版本兼容的 JDK（javac）；
- 能编辑 jar（zip 工具覆盖同名 class）。

## 利用步骤

1. 以压缩包打开 jar，用 JD-GUI 打开，搜索 `isTrial`、`encode`、报错字符串（"You may only define one egress Beacon"）定位类与方法。
2. 把目标 class 从 jar 里复制出来，`jad.exe License.class` 反编译出 `License.jad`，改名为 `License.java`（保持 `package common;`）。
3. 修改源码：`public static boolean isTrial() { return true; }`；`encode` 中跳过依赖 XOR.BIN 的编码；限制处按报错串改判断条件。
4. 重编译：`javac -classpath <tool>.jar License.java`（同目录生成 License.class）。
5. 用新 class 覆盖 jar 内原文件（客户端/服务端 jar 都需替换，原文强调「需要替换服务端和客户端的 JAR 文件」）。
6. 验证：重新生成/创建 listener 后，Malleable C2 头不再出现 `X-Malware:`；可建立多个同类 listener。

## PoC

```text
# 1) 取出 class（jar 内路径按包名）
jad.exe License.class                 # 生成 License.jad
mv License.jad License.java

# 2) 编辑：public static boolean isTrial() { return true; }
#    encode 方法跳过 XOR.BIN 编码；按报错串修改单 egress beacon 限制

# 3) 重编译并打回 jar
javac -classpath <tool>.jar License.java
# 用生成的 License.class 覆盖 <tool>.jar 中 common/License.class
```

试用版注入的原始逻辑（反编译截图）：

```java
try {
  if (License.isTrial()) {
    this.c2profile.addCommand(".http-get.server",   "!header", "X-Malware: X50!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    this.c2profile.addCommand(".http-post.server",  "!header", "X-Malware: X50!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    this.c2profile.addCommand(".http-stager.server","!header", "X-Malware: X50!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    this.c2profile.addCommand(".stage.transform-x86","append",  "X50!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    this.c2profile.addCommand(".stage.transform-x64","append",  "X50!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    CommonUtils.print_trial("Added EICAR string to Malleable C2 profile.");
    this.c2profile.addParameter(".hijack_remote_thread", "false");
  }
```

## 变体与关联

- 变体：用 javassist/ASM 直接在字节码层改方法返回值，不落地 Java 源码；或只改 `getTimeSinceStart()` 的计时起点来绕过期限（原文指出「网上绝大多数 3.8 都是直接改试用日期」，会留下 EICAR 注入特征）。
- 关联：同类「修改 C2 工具资源/代码后重新加载并解出明文」的逆向补丁（见 code-analysis/reverse/windows 下 C2 工具资源解密/加载相关卡）。
- 关联 `[[code-analysis-reverse-unpacking-classfinal-javaagent-runtime-class-dump]]`：另一条 Java 类运行时反编译/修改路线。
- 边界：jar 带数字签名或 class 校验时会发现替换；javac 版本过高会产生不兼容的 class 主版本号（低版本 JRE 无法加载）；仅修改客户端不能解除服务端侧限制（原文提示两边 jar 都要替换）。

## 检测与防御

- 检测（流量侧）：HTTP 头出现 `X-Malware:` 或 EICAR 测试串 `X50!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`（试用版 C2 的特征注入）→ IDS 规则可直接匹配；stage 数据尾部含同一 EICAR 串同理。
- 检测（主机侧）：客户端 jar 哈希/签名与正版不符；出现反编译工具（JD-GUI/JAD）与重新编译产物 class。
- 防御：使用正版授权；对客户端 jar 做哈希/代码签名校验；网络侧封禁/告警 EICAR 标志的头。
