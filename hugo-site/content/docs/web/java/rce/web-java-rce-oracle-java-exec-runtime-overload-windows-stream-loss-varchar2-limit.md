---
id: web-java-rce-oracle-java-exec-runtime-overload-windows-stream-loss-varchar2-limit
title: Oracle 10g Java 命令执行回显坑：Linux 用 exec(String[]) {/bin/bash,-c,args} 获得 shell 语义，Windows 用 exec(String) 避开 cmd /c 可执行文件子进程流丢失；varchar2 回显上限 4000 字节
type: scenario
domain: web
path: web/java/rce
technique: oracle-java-exec-runtime-overload-windows-stream-loss-varchar2-limit
tags:
- oracle
- java
- runtime-exec
- command-execution
- windows
- linux
- varchar2
- pitfall
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1525
  verified_at: '2026-12-22T11:05:53+08:00'
  notes: 已对照原文核对：Oracle 10g 两种 Java 命令执行入口（DBMS_EXPORT_EXTENSION / dbms_xmlquery.newcontext）前提、Runtime.exec 六重载与 Linux exec(String[]) {/bin/bash,-c,args} 得非交互式 shell、Windows（10.2.0.1.0 + 2003）cmd /c 调可执行文件子进程流丢失改用 exec(String)、varchar2 4000 字节上限与 CLOB/BLOB 未成功尝试均与原文一致；无图；affected_versions 未设（原文前提为 10g 环境，非受影响版本声明）。
url: /docs/web/java/rce/web-java-rce-oracle-java-exec-runtime-overload-windows-stream-loss-varchar2-limit/
draft: false
kb_aliases:
- Oracle Java 命令执行 Runtime.exec 重载
- Runtime.exec String[] bash -c
- Oracle Windows cmd /c 流丢失
- Oracle Java exec varchar2 4000
- Oracle Java 命令执行 坑
---

## 一句话结论

Oracle 10g 通过 Java 存储过程（`DBMS_EXPORT_EXTENSION` / `dbms_xmlquery.newcontext` 建 Java Source + `Runtime.getRuntime().exec`）执行系统命令时，回显方式要按系统选对 `exec` 重载：Linux 用 `exec(String[])` 传 `{"/bin/bash","-c",args}` 才能获得 shell 语法/非交互式 shell，只传单个字符串只能执行一条命令；Windows 反而用 `exec(String command)`，因为在 Oracle 10.2.0.1.0 + Windows 2003 下用 `cmd` 调可执行文件会另起进程、其输入输出流丢失无法捕获。此外 `varchar2` 返回最多 4000 字节，命令输出超过该长度会出错，需要分块读或改用 CLOB/BLOB（原文尝试 BLOB 未成功）。

## 原理

- Oracle 10g 的 Java 命令执行常用两种入口：`SYS.DBMS_EXPORT_EXTENSION` 创建 Java 包并定义执行命令函数；或 `dbms_xmlquery.newcontext()`（public role）。前提是 10g，仅需 create session 或其他普通权限（原文：其实还是 sys 用户比较好使）。
- `Runtime.getRuntime().exec` 有六个重载（`exec(String)`、`exec(String[])`、带 envp、带 dir 等），原文只讨论前两种：
  - **Linux**：推荐 `exec(String[] cmdArray)`，`cmd[0]="/bin/bash"`、`cmd[1]="-c"`、`cmd[2]=args`；这样获得一个非交互式 shell。若只传一个字符串，只能执行那一条命令，无法使用 bash 语法（`-c` 参数可以调用其他指令）。
  - **Windows**：推荐 `exec(String command)`。cmd 与 bash 不同：`/c` 参数分 DOS 内部指令与执行其他可执行文件两种情况；作者实测在某些环境（oracle 10.2.0.1.0 + windows 2003）用 Oracle 内置 Java 执行 exec 时，如果 `cmd` 调用了可执行文件，会另起一个进程，而此进程的输入输出流莫名不知所踪、无法捕获。所以应尽量用 `String command` 重载，把两种形式区分开来。
- **varchar2 4000 字节上限**：Oracle 中存储字符串一般用 `varchar2`（可与 Java String 隐式转换）；varchar2 最多 4000 bytes，命令输出超过该值 Oracle 执行会出错（原文：随便 ps、netstat 或读 .bash_history 就超过）。解决方案要么分块读，要么换 CLOB/BLOB；原文尝试 BLOB 但未成功（`BLOB.getEmptyBLOB()` 得到的空 BLOB 对其操作会报错，非空 BLOB 需从 Oracle 连接对象获得）。
- 场景背景：站库分离、数据库服务器无法连接外网时无法反弹 shell，只能通过 Oracle 正向连接执行命令，因此回显质量很关键。

## 触发条件

- Oracle 10g（原文环境含 10.2.0.1.0 + Windows 2003），具备 create session 或其他普通权限（或 sys）。
- 通过 DBMS_EXPORT_EXTENSION / dbms_xmlquery.newcontext 建立 Java Source 与 SQL 函数执行命令。
- 需要读取命令输出（回显）或执行带 shell 语法的命令。

## 利用步骤

1. 建立 Java 命令执行函数（见关联卡）。
2. Linux：Java 内用 `String[] cmd = {"/bin/bash","-c",args}; Runtime.getRuntime().exec(cmd);`。
3. Windows：用 `Runtime.getRuntime().exec(command)` 字符串重载，避免 `cmd /c` 调可执行文件时子进程流丢失。
4. 注意输出长度：varchar2 返回超 4000 字节会报错，需分块读取或改 CLOB/BLOB（BLOB 路径原文未给出完整利用实证）。

## PoC

```java
// Linux：数组重载 + bash -c
String[] cmd = new String[3];
cmd[0] = "/bin/bash";
cmd[1] = "-c";
cmd[2] = args;
Runtime.getRuntime().exec(cmd);
```

```text
// Windows：用字符串重载（Oracle 10.2.0.1.0 + 2003 下 cmd /c 调可执行文件会另起进程且流丢失）
Runtime.getRuntime().exec(command);
```

## 变体与关联

- 关联：[[web-generic-sqli-oracle-dbms-export-extension-java-cmd-reverse-shell]]、[[web-generic-sqli-oracle-dbms-xmlquery-java-source-command-exec]]、[[web-generic-sqli-oracle-java-source-dbms-jvm-exp-perms-command-exec]]（Oracle Java Source 命令执行各入口与授权）、[[web-java-rce-exec-overload-semantics-base64-brace-complex-command]]（Java exec 重载语义）。
- 边界：原文的 BLOB 返回大输出方案未编译通过/未解决（`getEmptyBLOB()` 不可操作）；分块读仅提及未展开。
- 变体：原文另提供非交互式 shell 客户端工具（配合 Oracle union 注入，可上传下载、爆破 ssh、端口扫描），属工具不展开。

## 检测与防御

- 检测：Oracle 中出现 `create and compile java source`、`language java` 函数、`dbms_java.grant_permission`、`DBMS_EXPORT_EXTENSION.GET_DOMAIN_INDEX_TABLES` 调用；数据库进程派生 cmd/bash 子进程。
- 防御：限制普通用户的 CREATE PROCEDURE/CREATE JAVA SOURCE 权限与 DBMS_EXPORT_EXTENSION 执行权限；Oracle JVM 权限最小化；监控数据库主机异常子进程。
