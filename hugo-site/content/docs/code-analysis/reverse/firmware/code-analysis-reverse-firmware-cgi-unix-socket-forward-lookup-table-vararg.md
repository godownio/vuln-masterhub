---
id: code-analysis-reverse-firmware-cgi-unix-socket-forward-lookup-table-vararg
title: 固件 CGI 跨进程转发逆向：薄 CGI 经 Unix socket 转发到后端 daemon 时用 socket 文件名 grep 找对端二进制，Ghidra 还原模块查表分发（stride 0x44 + 函数指针表）并对照 ARM 汇编找回反编译器丢弃的 snprintf vararg
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: firmware-cgi-unix-socket-forward-lookup-table-vararg-trace
tags:
- iot
- firmware
- reverse-engineering
- ghidra
- arm
- cgi
- unix-socket
- dispatch-table
- vararg
- command-injection
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1282
  verified_at: '2026-12-15T03:00:08+08:00'
  notes: 已对照原文全文与35张图核对：Unix socket 转发定位对端、0x44 步长查表+strcmp 分发、Ghidra 丢 snprintf vararg 后对照 ARM 汇编 R3、修复版格式串单引号 diff 均与原文一致；已修正标题错字（还原文模块→还原模块）。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-cgi-unix-socket-forward-lookup-table-vararg/
draft: false
kb_aliases:
- 固件 CGI 转发后端定位
- Unix socket 字符串找对端二进制
- Ghidra 查表分发还原
- Ghidra 反编译丢 vararg
- ARM R3 snprintf 第4参数
- 递归 grep 固件字符串
- 薄 CGI 后端 daemon 追踪
---

## 一句话结论

固件里的 `/cgi-bin/xxx` 可能只是一个薄 CGI：读完 stdin 后走 `socket/bind/sendto` 把请求经 Unix 域套接字转给另一个 daemon，真正的业务分发都在对端二进制里。此时要先用**端点/字段字符串和 socket 文件路径字符串做递归 grep** 找到对端二进制，再在 Ghidra 里还原"字符串查表（stride 0x44，表内嵌函数指针）+ strcmp 匹配 module 后调用 handler"的分发逻辑，最后在 handler 的 `switch(action)` 分支里追 `snprintf → popen` 类 sink；反编译器若丢掉 `snprintf` 的可变参数，就回到 ARM 汇编里确认寄存器（第 4 个参数在 R3）。

## 原理

- **单请求跨两个进程**：本例 `/cgi-bin/qcmap_web_cgi` 的 `main` 读 stdin 后调用解析函数（取 JSON/环境变量、做鉴权）再进 `FUN_000092ec → FUN_00008f3c`，后者做 `socket/bind/sendto`，bind `/www/qcmap_cgi_webclient_file`、sendto `/www/qcmap_webclient_cgi_file`。该二进制根本不处理 HTTP 套接字活动，HTTP 响应由对端 daemon（`QCMAP_Web_CLIENT`）的结果回填。
- **为什么靠 grep 字符串能定位对端**：固件 rootfs 里 grep 端点/请求字段（如 `webServer`）只会命中 CGI 及前端 JS；再 grep 转发用的 socket 文件名只剩 CGI 与 daemon 两个命中，从而把"谁在监听这个 socket"唯一确定。`grep -rIo <串>` 一次给出文件名与匹配行，避免无关输出。
- **为什么字符串没有 XREF**：对端二进制里 `webServer` 等模块名不在代码引用处，而在结构体查找表里（表项以模块名字符串开头，后续偏移放函数指针）。Ghidra 搜字符串看不到交叉引用时，要向下滚动找非空字节：把表项起始的 dword 转成指针（右键 Data→dword，或在其首字节按 `p` 创建指向函数的指针引用），就能把 `0x15384` 之类偏移还原成 `API_webServer_function` 并建立引用。
- **查表分发形态**：`parse_json` 从表头字符串 `"lan"` 地址开始、以 `0x44` 步长（循环到 0x12 项）遍历，用 `cJSON_GetObjectItem(request,"module")` 取模块名后 `strcmp(模块名, 表项名)`，命中则调用同表函数指针数组（`PTR_API_lan_function_00019714[base*0x11]`）并把 request/response JSON 传进去；这解释了为何 grep 字符串找不到直接调用：handler 是通过数据表的函数指针调用的。
- **为什么反编译器会丢 vararg**：`snprintf(buf, 200, fmt, arg)` 里 R0–R2 是显式参数，可变参数靠调用约定由调用点自己放寄存器。Ghidra 反编译本例时只显示了 `snprintf(acStack224,200,"...=%s;...")` 而漏掉第 4 个实参，但 ARM 汇编里 `ldr r3,[r6,#0x10]; cmp r3,#0x0` 明确在调用前把 `language` 字段指针放进 R3（`cJSON_GetObjectItem` 返回对象的 +0x10 偏移），因此 `%s` 的实参确实来自用户输入——这正是要确认的注入点。
- **ARM 细节**：`subs r6, r5, #0` 之类指令在反汇编里看似减法，实为等价 `mov r6, r5` 并更新 Z 标志（带 S 的指令置标志），紧跟 `beq` 做空指针判断；读汇编时要按 `SUBS/ADDS → 判零` 理解，不能当成算术运算。
- **新旧固件 diff 验证修复**：把修复版同一函数反编译对比，可以看到格式串从 `...=%s;...` 变为 `...='%s';...`（用户值被单引号包住），据此确认根因与修复点。

## 触发条件

- 拿到固件 rootfs（或可解包镜像），能用 grep 与 Ghidra/IDA 静态分析。
- Web 入口二进制中只含请求读取/转发逻辑（出现 `socket/bind/sendto`、`/tmp` 或 `/www` 下的 unix socket 路径），业务字符串与 `uci`/`popen` 等 sink 在别的二进制。
- 请求字段字符串在目标二进制里找不到代码 XREF（提示是表驱动分发）。
- 需要分析预认证攻击面或命令注入时；最好还有修复版固件可做 diff。

## 利用步骤

1. **抓包定位接口与字段**：用代理抓 Web 界面请求，记下端点（如 `/cgi-bin/qcmap_web_cgi`）、JSON 字段（`module`、`action`、`token`）与响应结构。
2. **grep 固件找候选二进制**：`grep -rIo webServer` 等，先列出所有命中；对只做转发的 CGI，再 `grep -rIo <socket 文件名>`（如 `qcmap_webclient_cgi_file`）确认对端 daemon，两个命中（CGI + daemon）即闭环。
3. **Ghidra 还原表分发**：打开对端二进制，找无 XREF 的模块名字符串；向上/向下滚到表头，确认步长（本例 0x44）与指针字段偏移；把 dword 转指针（按 `p` 或右键创建内存引用）得到 handler 名；读 `strcmp` 分发循环确认循环边界（如 0x12 项）。
4. **追 handler 到 sink**：反编译 handler（`API_webServer_function`），读 `action` 字段的 `switch` 分支；用 `cJSON_GetObjectItem` 找到请求字段取值处，追到 `snprintf` + `popen` 包装（`call_popen` = `popen(cmd,"r")+fread+pclose`）。
5. **核对汇编**：伪代码中 `snprintf` 参数缺失时看调用点前的汇编，确认第 4 参数寄存器（ARM: R3；8 字节以上参数在栈上）和它的来源（`ldr r3,[r6,#0x10]`）。
6. **构造请求验证**：用最小 JSON 请求（如 `{"module":"webServer","action":1,"language":"$(busybox telnetd)"}`）验证；有修复版时 diff 反编译确认修复方式。

## PoC

关键 grep：

```bash
# 找处理请求字段的二进制
grep -rIo webServer
# -> Binary file data/bin/QCMAP_Web_CLIENT matches
# -> Binary file system/WEBSERVER/www/cgi-bin/qcmap_web_cgi matches

# 用转发 socket 文件名锁定对端 daemon
grep -rIo qcmap_webclient_cgi_file
# -> Binary file data/bin/QCMAP_Web_CLIENT matches
# -> Binary file system/WEBSERVER/www/cgi-bin/qcmap_web_cgi matches
```

表分发伪代码形态（按反编译整理）：

```c
base = 0;
do {
    module_name = cJSON_GetObjectItem(request_json, "module");
    counter = base + 1;
    if (!module_name || !module_name->valuestring) break;
    if (!strcmp(module_name->valuestring, "lan" + base * 0x44)) {
        (*(code *)(&PTR_API_lan_function_00019714)[base * 0x11])(request_json, response_json);
        break;
    }
    base = counter;
} while (counter != 0x12);
```

反编译丢 vararg 的汇编证据（ARM）：

```asm
bl   cJSON_GetObjectItem
subs r6, r5, #0            ; 等价 mov r6, r5 并置 Z 标志
beq  case_skip
ldr  r3, [r6, #0x10]       ; language 字符串指针 -> snprintf 第 4 个参数
cmp  r3, #0
beq  case_skip
mov  r1, #0xc8             ; 200
ldr  r2, =fmt_uci_set      ; "uci set webserver.user_config.language=%s;..."
```

## 变体与关联

- **转发介质不止 Unix socket**：类似固件也可能经消息队列、localhost TCP 或 `/tmp` 命名管道把请求交给后端 daemon，思路一样：用通信路径字符串做 grep 锚点。
- **同方法已收录**：[[code-analysis-reverse-firmware-jhttpd-cgi-table-idapython-dump]]（jhttpd 路由表按 0x14 步长 IDAPython dump）与 [[code-analysis-reverse-firmware-httpd-conf-preauth-cgi-surface]]（从 httpd 配置推 pre-auth 攻击面）是同族的前置/自动化方法；本条侧重"跨进程链路 + 手动 Ghidra 查表 + vararg 核对"。
- **漏洞实例**：[[iot-tplink-m7350-qcmap-web-cgi-language-command-injection-cve-2019-12103]]（用本方法定位到的预认证命令注入 CVE-2019-12103）。
- **Ghidra 操作提示**：字符串无 XREF 时检查结构体/查表；dword 转指针后需右键"创建内存引用"才能在反汇编里显示函数名；调用树（References → Show Call Trees）可快速看上游调用者确认入口路径。

## 检测与防御

- 本条是逆向方法卡，不针对单一产品；对开发者/审计方的启示：转发型 CGI 与后端 daemon 之间如果鉴权只在其中一层做（本例 `action=1` 分支未过 token 校验），就会留下预认证面；拼入 shell 的参数必须加引号或白名单。
- 拿到厂商修复固件后对同一函数做反编译 diff（格式串、鉴权分支）是最快的修复确认方式；长效防御是避免在 `popen/system` 字符串中裸拼用户输入。
