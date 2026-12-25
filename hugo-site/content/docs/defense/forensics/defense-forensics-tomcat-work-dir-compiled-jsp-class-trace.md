---
id: defense-forensics-tomcat-work-dir-compiled-jsp-class-trace
title: JSP 源文件被删后从 Tomcat work 目录编译缓存取证：org/apache/jsp 下 .class 的首次执行时间与 Payload 命名目录还原注入点
type: scenario
domain: defense
path: defense/forensics
technique: tomcat-work-dir-compiled-jsp-class-forensics
tags:
- forensics
- tomcat
- jsp
- work-dir
- webshell
- incident-response
cve: []
severity: medium
confidence: medium
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/forensics/defense-forensics-tomcat-work-dir-compiled-jsp-class-trace/
draft: false
kb_aliases:
- Tomcat work 目录取证
- JSP 编译缓存 class
- org/apache/jsp
- JSP 源文件删除
- Tomcat 木马取证
---

## 一句话结论

攻击者上传 JSP 木马后会把自己上传的 `.jsp` 源文件删干净（`upload_dir` 下现存 0 个），但 Tomcat 会把 JSP 编译成 `.class` 缓存在 work 目录（`.../work/Catalina/localhost/<app>/org/apache/jsp/...`）：按时间/内容在 work 目录找含命令执行特征的编译文件（本次 50 个，首次执行时间集中在 11-19 21:58 到 11-20 07:47），再结合以 Payload 命名的目录看扫描阶段试过哪些注入类型，以及 upload_dir 里残留的 100 个扩展名测试文件，还原上传入口与时间线。

## 原理

- Jasper（Tomcat 的 JSP 引擎）首次访问 JSP 时把它编译为 `.class` 存到 work 目录；类名/路径对应原 JSP 路径（`org/apache/jsp/...`），源文件删除后 class 仍在，除非清空 work。
- 编译文件的 mtime/首次访问时间 = 木马首次被执行的时间；文件名/内容里可搜命令执行特征（`Runtime`、`ProcessBuilder`、`exec` 等）。
- Payload 命名的目录（如 `<...cmd="...">`、`Payload...`）反映扫描阶段试过的注入类型；upload_dir 里的扩展名测试文件反映后缀封堵尝试。
- 上传入口绕过线索：分号路径参数（如 `x.jsp;.jpg` 一类）绕过对 upload_dir 后缀的封堵。

## 触发条件

- Tomcat 承载 JSP；JSP 源文件被攻击者删除；work 目录未被清理/未被重启清空。
- 有主机文件系统访问权限（取证）。

## 利用步骤

1. 定位 work 目录：`ls -l <catalina.base>/work/Catalina/localhost/<app>/org/apache/jsp/`，按时间排序。
2. 筛含命令执行特征的 .class（字符串/反编译），统计数量与首次时间。
3. 看 work 下以 Payload 命名的目录，归纳扫描注入类型。
4. 看 upload_dir 的扩展名测试文件（如 100 个）与上传日志，还原上传入口与后缀绕过（分号路径参数）。
5. 重启前先取证（重启会清 work 缓存），与 `journalctl`、access log 交叉定时间线。

## PoC

```bash
# 1) 找 work 目录下编译后的 JSP class（按时间）
find <catalina.base>/work -path '*org/apache/jsp*' -name '*.class' -printf '%TY-%Tm-%Td %TH:%TM %p\n' | sort

# 2) 找含命令执行特征的编译文件（示意）
grep -rlE 'Runtime|ProcessBuilder|getRuntime|exec' <catalina.base>/work/Catalina/localhost/<app>/org/apache/jsp/ | wc -l

# 3) 扫描阶段残留的 Payload 命名目录 / upload_dir 测试文件
ls -la <upload_dir> | head
```

## 变体与关联

- 变体：work 目录被清/被重启后无 class 时，改从 access log、Tomcat 访问日志、JSP 源文件备份、内存马查杀工具找痕迹；其它容器（Jetty、WebLogic）的 JSP 编译缓存路径不同。
- 关联：[[defense-incident-response-jsp-include-fragment-unicode-backdoor-triage]]（JSP 后门排查）、[[defense-incident-response-linux-web-intrusion-triage-checklist]]（Linux Web 入侵排查清单）、[[defense-forensics-web-access-log-attacker-ip-triage]]（access log 定攻击 IP）。
- 边界：若攻击者同时清了 work 目录或服务已重启，编译缓存证据可能丢失，需靠日志与流量。

## 检测与防御

- 巡检：定期比对 work 目录与 webapp 源文件的对应关系，出现无源文件的 `org/apache/jsp` class 即告警。
- 保护证据：应急时先备份 work 目录再重启/清理。
- 加固：Web 目录禁止 Web 进程写入；上传目录禁止执行（nginx/容器层）；及时修补上传后缀校验。
