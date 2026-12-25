---
id: code-analysis-dynamic-fuzzing-java-afl-securitymanager-policy-sanitizer
title: Java AFL 模糊测试用 Java SecurityManager 策略文件当消毒器：白名单外的文件/套接字访问抛出未捕获 SecurityException 记为 AFL crash，TMSJSPGE 回放语料自动补全策略
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: java-afl-securitymanager-policy-sanitizer
tags:
- java
- fuzzing
- afl
- kelinci
- jqf
- securitymanager
- sanitizer
- policy
- sandbox
- harness
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1423
  verified_at: '2026-12-20T12:54:18+08:00'
  notes: 已对照原文全文核对（原文无图片，meta.images=0）：Commons Imaging 策略文件与 java -Djava.security.manager -Djava.security.policy=... Kelinci 启动命令逐字一致；Tika 1.17 策略按类归并且卡内标注非逐字摘要，与正文权限条目核对无遗漏；Kelinci 双进程/JQF 维护活跃但当时仅 -t 与基本 afl-cmin/java-afl 四个月未更新且未跑通、Commons Imaging 语料 hello→真实 JPEG 后 IMAGING-215、TMSJSPGE 回放语料补权限、2004 年无自动生成工具、x86 虚拟机约每秒 10 用例与七小时卡住等均与原文一致；已把「Tika 没跑出策略违例」改为忠实转述原文「没有一个崩溃表明，除了指定的 Java SecurityManager 策略，有其他问题被触发」（原文语义为崩溃未揭示策略之外的问题，原文未明确说策略违例从未触发）并同步 staging；新 JDK 弃用 SecurityManager 已在卡内标注非原文。未验证点：未复跑 Kelinci/JQF；原文以撤回/排除类 DoS 与低危未捕获异常为主，SecurityManager 消毒器在本篇属已验证可运行、尚未命中 SSRF/XXE 的方法论，已在卡内如实标注（severity low，confidence medium）；按 fuzzing 目录方法论卡惯例保留。dedup 20 候选全 new，无 related，非同链。
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-java-afl-securitymanager-policy-sanitizer/
draft: false
kb_aliases:
- Java SecurityManager fuzzing
- Java AFL fuzz 消毒器
- SecurityManager 策略文件模糊测试
- Kelinci Java fuzz
- JQF Java fuzz
- TMSJSPGE 策略生成
- Java fuzz sanitizer
- Java 模糊测试白名单策略
---

## 一句话结论

给 Java 解析目标做 AFL 模糊测试时，可以把 JVM 内置的 Java SecurityManager 当“文件/网络消毒器”：用 `java -Djava.security.manager -Djava.security.policy=<策略文件>` 启动 Kelinci/JQF 的 Java 进程，策略里只放行临时目录、输入目录、AFL 输出目录和 Kelinci 监听端口；目标一旦访问白名单外的文件或套接字（例如 XXE 去读文件、SSRF 发出连接）就抛未被捕获的 SecurityException，被 Java AFL 工具记为一次 crash。大目标的策略文件可用作者的小工具 TMSJSPGE 按“逐文件回放语料→遇到 SecurityException 就补一条 permission→重跑”的方式自动生成。

## 原理

- **为什么 Java fuzz 需要一个“消毒器”**：Java 的越界读写不会破坏内存，只抛异常（如 IndexOutOfBoundsException），AFL 语境下“crash”= 未捕获的 Java 异常，“hang”= 超时/挂起。作者关心的目标包括：未捕获 RuntimeException 之类的健壮性问题、资源管理问题（超时/高 CPU/磁盘/内存耗尽，对应 AFL hang）、常规 Java 安全问题（反序列化、SSRF、XXE 等）。要和 ASan 检测非法内存那样检测 XXE/SSRF，就需要一个“文件/网络消毒器”：白名单外的文件访问或套接字连接即中止进程。原生 AFL 生态没有现成的文件白名单消毒器，C/C++ 侧因文件系统函数可重入也不好写；Java 侧 JVM 自带的 SecurityManager 正好可以承担这个角色。
- **SecurityManager 当消毒器**：JVM 启动加 `-Djava.security.manager` 与 `-Djava.security.policy=<策略文件>`，策略用 `grant { ... }` 只授予 fuzzer 自身和目标所需的 `java.io.FilePermission`、`java.net.SocketPermission`、`java.lang.RuntimePermission`、`java.util.PropertyPermission`。目标代码做任何未授权的文件/套接字/属性访问都会抛 SecurityException；在 Kelinci/JQF 里这就是未捕获异常，落入 AFL 的 crashes，等价于“策略违例 crash”——候选 XXE/SSRF。
- **Kelinci 的运行形态**：每个 fuzz 实例两个进程——原生 C 侧用 AFL 变异输入并经 TCP socket 发给 Java 进程；Java 进程把输入喂给目标并把执行路径回传。原文提到它“有些笨拙”、Java 侧报错不总清晰、项目已停更 7 个月，但对 Agent 来说工作良好。
- **策略依赖输入类型，必须按语料调**：Apache Commons Imaging JPEG 解析器的策略很简单（见 PoC）；换到 Apache Tika 1.17（约 247 个 JAR 依赖）后，不同输入文件会走不同路径：PNG 与 PDF 需要的运行时属性权限不同，还有 PDFBox、Jackcess（.mdb）等触发的众多 PropertyPermission。作者用最小策略对全部语料做一遍“试运行”，遇 SecurityException 就补一条权限再跑；2004 年的资料称当时没有自动生成策略文件的工具，于是作者写了粗糙的 TMSJSPGE：把每个语料文件喂给目标进程（如 Tika），在策略里自动追加新规则。
- **原文实测结果与边界**：Commons Imaging 上跑了几小时 Kelinci + SecurityManager，策略没带来新结果；Tika 上则因 Kelinci 自身不稳定（“queue full”、超时、需重启实例、自建 works-for-me fork），作者称最失望的是“没有一个崩溃表明，除了指定的 Java SecurityManager 策略，有其他问题被触发”（可能因 Kelinci 配置脆弱，任意文件读写问题不易发现），最终只有资源管理类问题（挂起/无限循环、内存耗尽，按 DoS/资源耗尽排除规则不展开）和未捕获异常，未找到 SSRF 一类的问题；但仍认为 SecurityManager 消毒器思路有前景，社区（如 JQF 维护者）也称支持 SecurityManager 策略没有问题。此外，JQF 的超时只在插桩代码内生效（在未插桩代码里死循环会让 JQF 整体卡住），AFL 的 `-t` 等价支持也依赖工具实现。
- **工具生态背景**：JQF 基于 JUnit 单元测试、维护活跃（当时只支持 AFL `-t` 超时与基本 afl-cmin，更像面向开发者的工具）；java-afl 四个月未更新、作者始终没跑通。Kelinci 示例里的 Commons Imaging 语料只有一个 “hello” 文本文件，作者换成真实 JPEG 语料后很快 fuzz 出未捕获的 ArrayIndexOutOfBoundsException（作者报告为 IMAGING-215）——好的语料库是前提。

## 触发条件

- Java 目标与 harness 能跑在基于 AFL 的 Java fuzz 工具（Kelinci/JQF）下，且未被捕获的 Java 异常会被记为 crash；
- JDK 支持并允许 SecurityManager（原文环境为 Java 8/Java 10 时代；新版 JDK 对 SecurityManager 的弃用/禁用属通用边界，原文未提）；
- 策略里先放行 fuzzer 自身需要的权限（如 Kelinci 的 `modifyThread`、监听端口、输入/输出/corpus 目录、临时目录与目标 JAR 的读权限），否则 harness 自己就会触发 SecurityException；
- 语料要覆盖目标的各种输入分支（不同文件类型的权限需求不同，策略需按完整语料生成，否则会误报）。

## 利用步骤

1. 为目标的 Java harness 写最小策略文件：只放行 `/tmp`、`in_dir`、AFL 输出目录（含 master/slave 子目录）与 Kelinci 监听端口（如 `localhost:7007`），外加 `RuntimePermission "modifyThread"`。
2. 用 `-Djava.security.manager -Djava.security.policy=<策略>` 启动 fuzz 进程，例如 `java -Djava.security.manager -Djava.security.policy=java-security-policy.txt -Djava.io.tmpdir=/tmp/ -cp bin-instrumented:commons-imaging-1.0-instrumented.jar edu.cmu.sv.kelinci.Kelinci driver.Driver @@`。
3. 对大型目标（如 Tika）先做策略生成：用 TMSJSPGE 一类循环把语料每个文件喂给目标，每次 SecurityException 就往策略里补对应 permission，直到整批语料不再有权限异常；期间若目标挂起要剔除该文件再继续。
4. 启动 afl-fuzz 实例（Kelinci 需要原生侧与 Java 侧配合；AFL `-t` 处理超时）；观察 crashes 目录——除目标自身未捕获异常外，策略违例（SecurityException）即白名单外的文件/套接字访问线索，按 XXE/SSRF 候选排查。
5. 不同输入类型（PNG/PDF/.mdb 等）会引入不同 PropertyPermission，换语料后要重新跑一遍策略生成。

## PoC

Commons Imaging JPEG 解析器的 Kelinci 策略文件（原文）：

```text
grant {
    permission java.io.FilePermission "/tmp/*", "read,write,delete";
    permission java.io.FilePermission "in_dir/*", "read";
    permission java.io.FilePermission "/opt/kelinci/kelinci/examples/commons-imaging/out_dir/*", "read, write, delete";
    permission java.io.FilePermission "/opt/kelinci/kelinci/examples/commons-imaging/out_dir/master/*", "read, write, delete";
    permission java.io.FilePermission "/opt/kelinci/kelinci/examples/commons-imaging/out_dir/master0/*", "read, write, delete";
    permission java.io.FilePermission "/opt/kelinci/kelinci/examples/commons-imaging/out_dir/master1/*", "read, write, delete";
    permission java.io.FilePermission "/opt/kelinci/kelinci/examples/commons-imaging/out_dir/slave/*", "read, write, delete";
    permission java.io.FilePermission "/opt/kelinci/kelinci/examples/commons-imaging/out_dir/slave0/*", "read, write, delete";
    permission java.io.FilePermission "/opt/kelinci/kelinci/examples/commons-imaging/out_dir/slave1/*", "read, write, delete";
    permission java.net.SocketPermission "localhost:7007-", "accept, listen, resolve";
    permission java.lang.RuntimePermission "modifyThread";
};
```

带 SecurityManager 启动 Kelinci Java 进程（原文命令）：

```bash
java -Djava.security.manager -Djava.security.policy=java-security-policy.txt \
  -Djava.io.tmpdir=/tmp/ -cp bin-instrumented:commons-imaging-1.0-instrumented.jar \
  edu.cmu.sv.kelinci.Kelinci driver.Driver @@
```

Apache Tika 的完整策略比上面多得多（原文列出约 30 条），按类别归并如下（非逐字摘录）：

```text
Kelinci 自身：RuntimePermission "modifyThread"；
  SocketPermission localhost:7007 / 7008 / 7009 / 7010 "listen, resolve" 与 [0:0:0:0:0:0:0:1]:* "accept, resolve"；
  FilePermission in_dir/* (read)、corpus/* (read, write)、crashes/* (read)、out_dir/* (read, write)
Tika 目标：FilePermission tika-app-1.17.jar 与 tika-app-1.17-instrumented.jar (read)、/tmp/* (read, write, delete)
  RuntimePermission "getenv.TIKA_CONFIG"、PropertyPermission "file.encoding" 等
Tika/PDFBox/Jackcess 等触发的 PropertyPermission（org.apache.tika.*、tika.config、org.apache.pdfbox.*、
  pdfbox.fontcache、user.home、com.ctc.wstx.returnNullForDefaultNamespace、com.healthmarketscience.jackcess.* 等）
```

## 变体与关联

- `code-analysis-dynamic-fuzzing-malintent-jvmti-intent-greybox`：JVM/JVMTI 侧的灰盒 fuzzing（Android Intent），同样以 JVM 插桩/agent 为手段，但目标是构件接口而非解析库，且 oracle 是静态规范。
- 关联方向相反：`binary-pwn-sandbox-escape-java-setsecuritymanager-null-disable` 等 Java sandbox escape 卡研究的是“逃出 SecurityManager”，本卡则把 SecurityManager 当 fuzz 的白名单消毒器。
- 工具/变体：Kelinci（双进程，原生 AFL 侧 + Java 侧，需自建 fork 才在 Tika 上稳定）与 JQF（JUnit 风格、维护活跃但当时超时只在插桩代码内生效）；作者后来另加 32 位 x86 VMware 虚拟机并用 Java 8 重设 JQF（约每秒 10 个用例），跑数天后实例仍会因特定输入在约 7 小时后卡住，需清理挂起输入反复重启，五轮迭代后发现多个问题。
- 配套：TMSJSPGE（作者自写的粗略策略生成器，按语料回放补权限）；作者计划后续写原生文件/套接字消毒器，并对其它 Apache Commons 解析器（如 PNG）继续用 Kelinci/JQF + SecurityManager 策略。
- 原文中实际发现的问题多为挂起/死循环/内存耗尽（属于 DoS/资源耗尽）与低危未捕获异常（PDFBox 栈溢出、Commons Compress ZipFile 越界、VorbisJava IllegalArgumentException），按规则未单独立卡；SecurityManager 策略违例（SSRF/XXE）在本篇中尚未出现成功案例——该方法是“已验证可运行、尚待命中”的探测手段。

## 检测与防御

- 对防御方（被测 Java 服务/解析库）：避免把不受信输入交给会发起外联或读任意路径的解析路径；对 XML 禁用外部实体、对 URL/文件路径做白名单；资源管理上对解析调用加超时与大小限制（防挂起/OOM）；上线前用 `-Djava.security.manager` 策略跑一遍语料回放与 fuzz，能提前暴露越权文件/网络访问。
- 对 fuzzing 实践者：策略文件要按输入类型维护（PNG/PDF/.mdb 权限不同），不要为了省事放 `AllPermission`；把 crashes 中 SecurityException 与目标自身异常分开归类；注意 Kelinci 双进程同步会吞掉部分挂起、JQF 超时不覆盖未插桩代码；用新 JDK 时 SecurityManager 已弃用/禁用，需要换用 JVMTI agent/自定义 SecurityManager 替代方案。
- 检出思路：Java 进程以 `-Djava.security.manager` 启动、策略文件只含少量 `grant`；日志里出现 `java.security.AccessControlException`/`SecurityException` 堆栈（来自解析库路径即可疑）；fuzz 工具（Kelinci/JQF）的监听端口与大量 crash 文件。
