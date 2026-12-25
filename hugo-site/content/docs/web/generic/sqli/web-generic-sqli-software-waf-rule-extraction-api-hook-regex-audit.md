---
id: web-generic-sqli-software-waf-rule-extraction-api-hook-regex-audit
title: 本地软件类 WAF 规则白盒提取：HOOK 文件写入截获解密后的规则、反编译未混淆规则模块，再按正则固定空白假设定向绕过 SQL 注入
type: scenario
domain: web
path: web/generic/sqli
technique: software-waf-rule-extraction-api-hook-regex-audit
tags:
- sqli
- waf-bypass
- waf-rule-extraction
- api-hook
- reverse
- safedog
- yunsuo
- windows
- dotnet
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1180
  verified_at: '2026-12-13T19:01:13+08:00'
  notes: 已对照原文与55张图核对；图31云锁XML规则CDATA密文与描述明文、图40安全狗VTC系列文件与HookWinApi.dll注入进程、图41 MyWriteFile经is_contain过滤后旁路复制缓冲、图42规则表含select[,-9]等正则均与原文一致；修正安全狗目录文件名与Hook过滤表述；未在真实WAF上执行Hook，未复跑PoC
url: /docs/web/generic/sqli/web-generic-sqli-software-waf-rule-extraction-api-hook-regex-audit/
draft: false
kb_aliases:
- 软件 WAF 规则提取
- WAF 规则文件解密
- HOOK WriteFile 截获规则
- 安全狗规则逆向
- 云锁规则反编译
- 规则正则缺陷审计
- 白盒审计 WAF 规则
---

## 一句话结论

对本地部署的软件类 WAF（安全狗、云锁等），规则集就集成在产品里，虽然常以加密资源形式存放，但无需完整逆向解密算法：用 API Hook 截获产品把“解密后规则”写入临时文件的缓冲，或直接反编译未混淆的 .NET 规则模块，即可拿到明文规则做白盒审计；审计出正则/字符串规则对“关键字+固定空白/固定函数括号”的假设后，就能针对性构造仍合法执行的 SQL 语法完成注入绕过。

## 原理

- **硬件/云 WAF 与软件 WAF 的测试差异**：硬件与云 WAF 只能黑盒测试；软件 WAF 的规则随程序分发，攻击者可在测试机安装、观察进程与文件，属于可白盒的对象。
- **规则往往加密存放**：示例产品的规则目录里是若干 XML/数据文件，规则值落在 CDATA 中且形似密文（同一文件中防护描述为明文），直接读文件拿不到规则明文。
- **Hook 写文件比逆向解密算法便宜**：产品运行时必须把解密后的规则交给匹配引擎，常见实现会写临时文件或缓存文件。Hook `WriteFile`/`WriteFileEx`（或更底层文件过滤驱动/ETW），在写入时按文件名特征过滤并对缓冲区做旁路复制，就能拿到明文规则，完全跳过解密算法复现。
- **未混淆 .NET 规则可直接反编译**：用 C# 实现的 WAF 若未混淆，规则表与匹配逻辑可直接从程序集反编译读出，连 Hook 都不需要。
- **规则形态决定绕过面**：软件 WAF 的 SQL 规则常是正则或子串匹配，假设了“关键字后跟固定空白”“函数名后紧跟括号”“敏感表名是 information_schema”等。审计这些假设即可找到破坏匹配但仍被数据库接受的写法（注释/换行/版本注释当空白、关键字与函数名间插注释、一元运算符紧邻 SELECT、反引号把敏感表名当标识符等）。示例规则中可见 `select[,-9]\s*(user|database)\s*\(\s*\)`、`information_schema`、`\bbbenchmark\b`、`;\s*delete`、`order\s+by\b` 一类固定模式，均可被上述写法绕过。
- **收益与边界**：同一版本产品的规则对所有客户一致，找到的绕过可横向复用；但规则会随更新变化，且仅对使用该产品的目标有效。Hook/反编译需要能在目标环境安装或接触到 WAF 进程，属于“先拿到产品再做白盒”的路径。

## 触发条件

- 目标使用本地软件类 WAF（规则集成在产品内），且测试者能在测试环境安装、运行、接触其进程与安装目录；或拿到了产品的安装包/程序集。
- WAF 规则以加密资源形式存放，但运行时存在明文落盘、内存明文或未混淆的规则模块。
- 测试者具备向 WAF 进程注入 DLL / 加载 Hook 的权限（同用户或管理员）。
- 后端数据库类型明确，能把审计出的语法特性映射到对应 DB（MySQL/Oracle/MSSQL 的注释、空白、标识符规则不同）。

## 利用步骤

1. 在测试机安装目标 WAF，记录安装目录、进程模块、规则/缓存/临时目录（示例安全狗目录下可见 `VTCDe001.dat`、`VTCUser.dat` 等多份 VTC* 配置与数据文件）。
2. 判断规则存储形态：直接 strings/十六进制查看是否为密文；若是明文则跳到第 4 步。
3. 对 C/C++ 实现：定位规则加载与写盘路径后，写一个 Hook `WriteFile` 的 DLL，按文件名关键字过滤（示例代码为 `is_contain(FileName)`）把写入缓冲另存为文件；注入到 WAF 进程并触发规则重载/升级，收集明文规则。对 C# 实现：直接反编译程序集读取规则表与匹配函数。
4. 审计规则：整理出 SQL 相关正则/黑名单，标记其对空白、函数括号、关键字顺序、敏感表名的固定假设。
5. 针对每条规则构造“破坏匹配但数据库仍执行”的等价写法：注释/换行/版本注释替代空白，函数名与括号间插注释，SELECT 后紧邻一元运算符或字面量，反引号包裹敏感标识符等。
6. 回到受保护目标做黑盒验证（控制变量法逐条确认），把可用变体组合成完整注入 payload。

## PoC

Hook 旁路的最小形态（C，示意，注入 WAF 进程后只对规则临时文件复制缓冲）：

```c
BOOL WINAPI MyWriteFile(HANDLE h, LPCVOID buf, DWORD n, LPDWORD written, LPOVERLAPPED ov) {
    TCHAR name[MAX_PATH] = {0};
    /* 取句柄对应文件名；示例按规则临时文件名特征过滤 */
    if (GetFinalPathNameByHandle(h, name, MAX_PATH, 0) && wcsstr(name, L"_rule"))
        DumpToFile(name, buf, n);              /* 明文规则另存 */
    return RealWriteFile(h, buf, n, written, ov);
}
```

规则审计后可对应出的绕过方向（示意）：

```text
规则 select[,-9]\s*(user|database)\s*\(\s*\)   ->  select/**/user/**/(/**/) / select+user
规则 information_schema                         ->  `information_schema`（反引号标识符）
规则 order\s+by                                 ->  order/**/by / order%0aby
```

说明：按原文思路整理，Hook 实现与规则文件特征需按目标产品调整；未在真实目标上执行。

## 变体与关联

- **规则文本级绕过**：拿到规则后最常见的缺陷是固定空白与固定函数括号，具体 payload 见 [[web-generic-sqli-safedog-comment-parser-differential-regexp]]（注释填充 fuzz + 版本注释）、[[web-generic-sqli-five-position-delimiter-fuzz-waf-bypass]]（五位置分隔符 fuzz，含云锁实测命中）、[[web-generic-sqli-versioned-comment-newline-tamper-waf-bypass]]（版本注释+换行 tamper）。
- **其它软件的规则获取**：未混淆 .NET 直接反编译；加壳/混淆产品可先脱壳或用内存 dump；若规则只在内存解密，可用调试器在匹配引擎入口下断读参数。
- **通用化**：任何“随客户端分发规则”的安全产品（主机 WAF、RASP、EDR 规则、浏览器插件过滤规则）都适用同一思路：优先找规则的运行时明文形态，而不是硬解存储格式。
- **边界**：WAF 若把规则只保留在受保护内存且不落盘、或对注入/调试有自保护（进程保护、驱动校验），Hook 路径受阻；规则更新会淘汰已发现的绕过；本文方法只解决“知道规则”，实际注入仍需目标存在注入点。

## 检测与防御

- 产品侧：规则资源始终加密且只在内存解密，避免明文落盘；对自身进程做完整性校验与反注入（防 DLL 注入/Hook）；规则下发使用签名与按客户差异化，降低一份绕过全网复用的收益。
- 应用侧：参数化查询/预编译从根源消除 SQL 注入，不把 WAF 当作唯一防线；数据库最小权限、关闭详细报错。
- 检测：WAF 进程出现未知模块加载、`WriteFile` 被 inline hook、规则目录出现额外副本；同一来源在短时间对关键字边界做大量变体探测（fuzz 特征）。
