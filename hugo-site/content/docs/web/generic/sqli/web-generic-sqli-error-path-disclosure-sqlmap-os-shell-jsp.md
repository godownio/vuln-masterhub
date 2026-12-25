---
id: web-generic-sqli-error-path-disclosure-sqlmap-os-shell-jsp
title: 后台 MySQL DBA 注入写 Shell：Tomcat 报错泄露绝对路径后 sqlmap --os-shell 上传 JSP
type: scenario
domain: web
path: web/generic/sqli
technique: error-page-path-disclosure-then-sqlmap-os-shell
tags:
- sqli
- mysql
- dba
- sqlmap
- os-shell
- webshell
- jsp
- tomcat
- windows
- path-disclosure
- error-page
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V947
  verified_at: '2026-11-18T03:39:42+08:00'
  notes: '已对照原文与关键图11-18核对：删除型 delete...where id=''"+ID+"''、表名拼接 select * from task_+paper_id、sqlmap 识别 boolean/error/time/UNION 17列且 current user is DBA: True（图15）与原文一致；图17 Tomcat 500 页确含 org.apache.jasper.JasperException: Exception in JSP: /admin/object/object_upload_answer.jsp:30 与 SecurityException 扩展名限制，正文另述备份功能报错泄露 d:\exam\bak\；--os-shell 因无 web 绝对路径失败后携带泄露路径成功进入 sqlmap file uploader（图18，.jsp URL 可达即证明 stager 已落盘）。未验证点：原文未截图最终访问 JSP 马回显，仅到上传器可任传文件；PoC 未本机复跑；无组件版本，affects 未填符合原文。dedup 10 候选（sqlmap os-shell 兜底、OUTFILE/general_log、库名猜路径、旁站写马等）均为互补非同链。'
url: /docs/web/generic/sqli/web-generic-sqli-error-path-disclosure-sqlmap-os-shell-jsp/
draft: false
kb_aliases:
- sqlmap os-shell 写 JSP
- SQL 注入写 webshell 找不到路径
- Tomcat 报错泄露绝对路径
- 备份功能报错泄露 web 路径
- MySQL DBA 注入 getshell
- JSP 站点注入写 shell
---

## 一句话结论

拿到 MySQL DBA 权限的后台 SQL 注入后，Windows/JSP 站点写 Shell 的瓶颈往往不是注入本身，而是不知道 Web 绝对路径；此时可以故意触发后台文件类功能（备份、上传）的异常，让未屏蔽报错的 Tomcat 500 页面把 JSP 源路径与部署绝对路径打进堆栈，再把路径喂给 `sqlmap --os-shell` 完成文件上传写 JSP webshell。

## 原理

- **DBA + FILE 权限决定了注入能延伸到文件系统**：MySQL 账号具备 DBA/`FILE` 权限时，可通过 `INTO OUTFILE` 或 sqlmap 的 `--os-shell` 文件上传组件把任意内容写到数据库进程可写的目录。sqlmap 的 `--os-shell` 在 MySQL 上正是走"上传文件到已知绝对路径"的路径，因此**必须先知道一个真实存在的 Web 可访问绝对目录**，否则写出去的文件无法被 Tomcat 解析。
- **Windows 下路径无法靠猜**：盘符、安装目录、站点目录名都不固定，按 26 个盘符逐一试写成本高且容易失败；UNC 带外注入虽可行，但在已有联合/报错回显的情况下没有必要。
- **Tomcat 默认错误页是路径泄露源**：JSP 编译/执行异常会抛出 `org.apache.jasper.JasperException`，500 错误页默认展示异常信息、JSP 文件逻辑路径、源码行号与完整调用栈；后台的备份、导入、上传等**文件操作功能**最容易触发这类异常（目录不存在、扩展名被拒、权限不足），异常信息与堆栈中常带有部署目录的绝对路径。原文通过后台备份功能报错直接拿到 `d:\exam\bak\` 这类绝对路径。
- **为什么后台功能更好用**：文件类功能的报错由应用代码主动抛出，错误信息往往包含业务侧拼接的文件系统路径（备份目录、临时目录），比盲目触发通用 500 更能直接给出可写目录；同时后台功能本身已在弱口令/越权后可访问。
- **注入点选择影响可自动化程度**：同一系统里可能同时存在删除型注入（`delete ... where id='$id'`）、表名拼接注入（`select * from task_$paper_id`）与普通值位置注入。删除型会破坏数据不能跑 sqlmap；表名位置的注入要先得到真实表名（前缀拼接导致表名字典 FUZZ 无效）。审计源码定位到值位置可控、且布尔/报错/时间/UNION 均有回显的注入点，才适合交给 sqlmap。

## 触发条件

- 目标为 Java/JSP（Tomcat/Jasper）站点，后台存在 SQL 注入且注入点支持自动化探测；数据库账号为 DBA 或具备 `FILE` 权限、`secure_file_priv` 允许写入目标目录。
- Tomcat/应用未屏蔽详细报错：500 错误页或响应体中带 JasperException 堆栈、JSP 路径或源码行号。
- 后台存在文件操作类功能（备份、恢复、上传、导出），可被诱导产生包含绝对路径的异常。
- 攻击者能访问到写出的文件（路径在 Web 根或静态可解析目录内）。

## 利用步骤

1. 后台注入点用 sqlmap 确认类型与权限：原文注入点为 POST 参数，sqlmap 识别出 boolean-based blind、error-based、time-based blind 与 17 列 UNION，`current user is DBA: True`（据输出判断为 Windows 环境）。
2. 尝试 `sqlmap --os-shell`：因不知道 Web 绝对路径，上传失败；按盘符逐一遍历同样失败。此阶段不要继续死磕路径字典。
3. 转向信息泄露：调用后台备份/上传等功能并故意制造异常（如上传不允许的扩展名、备份到不存在的目录）。Tomcat 500 页返回 `org.apache.jasper.JasperException: Exception in JSP: /admin/object/object_upload_answer.jsp:30` 形式的堆栈；备份功能报错进一步给出 `d:\exam\bak\` 绝对路径。
4. 携带已知绝对路径再次执行 `sqlmap --os-shell`，进入 sqlmap file uploader 上传 JSP 文件（原文图显示 file uploader 页面与上传成功）。
5. 访问上传后的 JSP 文件获得命令执行/webshell。

## PoC

原文核心 PoC 为 sqlmap 会话（参数名与路径已脱敏），等价最小流程：

```
# 1) 确认注入与权限（POST 请求保存为 req.txt，星号标记注入点）
sqlmap -r req.txt --batch --dbs
sqlmap -r req.txt --is-dba        # -> True

# 2) 无路径时 --os-shell 会失败，先触发后台文件功能异常拿绝对路径
#    例：备份到不存在的目录 / 上传黑名单扩展名，观察 500 堆栈中的 JasperException 路径

# 3) 把泄露的绝对路径作为上传目录，再次取 shell
#    原文走 sqlmap --os-shell 的 file uploader；也可直接用文件上传功能
sqlmap -r req.txt --os-shell
#    或在非交互模式下指定本地文件与远端绝对路径
sqlmap -r req.txt --file-write shell.jsp --file-dest "d:\\exam\\bak\\shell.jsp"
```

注入点代码形态（原文审计片段，参数名脱敏）：

```java
String paper_id = request.getParameter("paper_id");
rs = stmt.executeQuery("select * from task_" + paper_id + " ...");   // 表名拼接，需先知表名，不适合直接利用
String id = request.getParameter("id");
test.executeUpdate("delete from xxx_info where id = '" + id + "'");  // 删除型，跑自动化会破坏数据
```

真正可用的注入点位于普通值位置，sqlmap 全类型识别成功。前台另有一处 `select * from userinfo where user_id = '" + name + "'` 拼接注入（未包含后台 check.jsp），原文仅审计发现，未实际利用。

## 变体与关联

- **MSSQL 同样思路**：无报错路径时用 `xp_cmdshell for /r` 全盘定位上传的标记文件（另见 MSSQL 路径发现卡），MySQL 侧则依赖 `INTO OUTFILE` + 已知目录。
- **路径泄露的其他来源**：目录扫描命中备份压缩包、源码泄露仓库、报错页直接回显物理路径、`@@datadir`/`@@basedir` 等数据库变量（后者给的是 MySQL 目录，不一定是 Web 目录）。
- **写 Shell 失败时**：`secure_file_priv` 限制、目录不可写、Web 目录不在数据库可写范围时，可退化为读文件（`LOAD_FILE`）找配置/凭据，或用日志写（general_log）方式，但同样依赖已知路径。
- **同链的注入点选择经验**：删除型、表名拼接型注入点不适合直接上 sqlmap，优先在源码里找值位置可控且有回显的注入点。

## 检测与防御

- 参数化查询/预编译，禁止字符串拼接 SQL；表名、列名等标识符使用白名单映射。
- 数据库最小权限：业务账号禁止 DBA、FILE 权限，`secure_file_priv` 指向空目录或受限目录。
- 关闭详细错误页：Tomcat 配置自定义 500 页；JSP 设置 `isErrorPage`/错误转发；框架层关闭堆栈回显（如 Spring `server.error.include-stacktrace=never`）。
- 部署与数据分离：Web 根目录与备份目录独立，备份目录不放 Web 可访问路径下；数据库进程对 Web 目录无写权限。
- 检测：监控后台备份/上传功能的高频异常调用与 500 错误页中大量堆栈输出；数据库审计关注 `INTO OUTFILE`、大量 UNION 探测与 sqlmap 特征请求。
