---
id: web-java-component-weblogic-tmp-wl-internal-wl-user-webroot-drop
title: WebLogic RCE 后定位 Web 绝对路径并落 WebShell：AdminServer/tmp 下 _WL_internal（内置 bea_wls_internal、uddiexplorer、bea_wls9_async_response）与 _WL_user（用户应用）的 war 目录即 Web 根，find -name / for /r / config.xml 反查
type: scenario
domain: web
path: web/java/component/weblogic
technique: weblogic-admin-tmp-wl-internal-wl-user-war-webroot-drop
tags:
- java
- weblogic
- webroot
- path-discovery
- webshell
- post-exploitation
- war
- linux
- windows
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1517
  verified_at: '2026-12-22T08:30:59+08:00'
  notes: 已对照原文核对：AdminServer/tmp 下 _WL_internal 三个内置应用与 _WL_user 展开口录即 Web 应用根、三例 war 落点路径、find -name / for /r / config.xml 反查方式均与原文一致；本卡不设 affected_versions（原文两 CVE 的受影响版本属既有 CVE 卡，不在本卡）；外链图未下载；未实机复跑。
url: /docs/web/java/component/weblogic/web-java-component-weblogic-tmp-wl-internal-wl-user-webroot-drop/
draft: false
kb_aliases:
- WebLogic Web 绝对路径定位
- WebLogic _WL_internal
- WebLogic _WL_user
- WebLogic tmp war 目录
- bea_wls_internal uddiexplorer 上传 shell
- WebLogic find -name jsp
- WebLogic for /r 找 jsp
- WebLogic 反序列化 上传 webshell 路径
- WebLogic config.xml web 路径
---

## 一句话结论

WebLogic 的 Web 应用不挂在固定 webroot：用户部署的应用在 `domains/<域>/servers/<服务器>/tmp/_WL_user/<应用>/<随机>/war/`，内置应用在 `.../tmp/_WL_internal/<应用>/<随机>/war/`（原文环境 ls 出 bea_wls9_async_response、bea_wls_internal、uddiexplorer 三个）。拿到反序列化等命令执行或文件上传后，即使没有 `_WL_user`（用户应用），也可把 shell 写进任一内置应用的 war 目录（原文：`.../bea_wls_internal/9j4dqk/war/1.txt`、`.../uddiexplorer/5f6ebw/war/jspy.jsp`），再经对应上下文访问；war 的绝对路径可用 `find -name <已知文件>.jsp`（Linux）、`for /r c:\ %i in (file*.jsp) do @echo %i`（Windows）或读 `config/config.xml` 反查。

## 原理

- WebLogic 把部署的应用以展开目录形式放在 `servers/<Server>/tmp/` 下：`_WL_internal` 是产品自带内部 Web 应用（原文 10.3.6 环境列出 `bea_wls9_async_response`、`bea_wls_internal`、`uddiexplorer`），`_WL_user` 是用户部署的应用（原文弱口令演示部署 hello 后出现 `_WL_user/_appsdir_hello_war/hnt8u/war/`）。
- 每个应用目录下的 `<随机>` 段是部署时生成的随机名，其 `war/` 目录就是该应用的 Web 根，URL 上下文为 `/<应用名>/`。内置应用默认存在，所以没有用户应用（`_WL_user` 不存在）时仍有可用的 Web 根可写。
- 反序列化等漏洞由 WebLogic 进程执行命令/文件写入，进程账户对 `tmp` 下 war 目录通常有写权限，因此可直接把 JSP（或先放文本）写进 war 目录，由容器按 URL 提供——原文实测向 bea_wls_internal 与 uddiexplorer 的 war 目录上传成功。
- 找绝对路径的三种做法：Linux `find -name file.jsp`（用已知应用里的某个 jsp 文件名，如 hello 项目的 file.jsp）；Windows cmd `for /r c:\ %i in (file*.jsp) do @echo %i` 递归枚举；或直接看 `config/config.xml` 的部署描述确定应用绝对路径。
- 为什么强调"找路径"：T3 等反序列化利用很多只能命令执行/盲目上传，不知道应用名、随机子目录与 Web 绝对路径就找不到落点；而 `tmp/_WL_internal` 目录名可通过 `ls` 枚举。

## 触发条件

- 已获得 WebLogic 的命令执行或任意文件上传/写入（原文为 T3 反序列化工具，CVE-2015-4852；也可来自 wls-wsat、CVE-2017-10271 等）。
- WebLogic 进程账户对 `servers/<Server>/tmp` 下相应 war 目录有写权限（默认展开部署即如此）。
- 能枚举或猜到 `_WL_internal` 下存在的内置应用名及其上下文路径，并可从网络访问 7001 的对应上下文。
- 若只有回显命令执行，需能读取命令输出以拿到绝对路径；盲执行时需改用带外回读手段。

## 利用步骤

1. 命令执行后先看展开口录：`ls /root/Oracle/Middleware/user_projects/domains/base_domain/servers/AdminServer/tmp/`（原文环境路径），看是否存在 `_WL_user`；再 `ls .../tmp/_WL_internal/` 列出内置应用（原文得到 `bea_wls9_async_response`、`bea_wls_internal`、`uddiexplorer` 三个）。
2. 若没有 `_WL_user`（无用户部署应用），任选一个内置应用的 war 目录作为落点：`.../tmp/_WL_internal/bea_wls_internal/<随机>/war/` 或 `.../tmp/_WL_internal/uddiexplorer/<随机>/war/`。
3. 用 RCE 工具的文件上传/写文件（或目标 wget）把 shell 写入 war 目录。原文示例：`.../tmp/_WL_internal/bea_wls_internal/9j4dqk/war/1.txt`、`.../tmp/_WL_internal/uddiexplorer/5f6ebw/war/jspy.jsp`；弱口令部署过 hello 应用的场景为 `.../tmp/_WL_user/_appsdir_hello_war/hnt8u/war/1.txt`。
4. 不知绝对路径时反查：Linux `find -name file.jsp`（hello 项目里有 file.jsp）；Windows `for /r c:\ %i in (file*.jsp) do @echo %i`；或读 `config/config.xml` 看应用部署目录。
5. 按内置应用的上下文访问落地文件：`/bea_wls_internal/<文件>`、`/uddiexplorer/<文件>`（用户应用按其上下文如 `/hello/<文件>`）；落地为 JSP 即为 WebShell。

## PoC

```bash
# 1) 列 Web 应用展开口录（原文环境）
ls /root/Oracle/Middleware/user_projects/domains/base_domain/servers/AdminServer/tmp/
#   -> 有 _WL_internal；无用户应用时没有 _WL_user
ls /root/Oracle/Middleware/user_projects/domains/base_domain/servers/AdminServer/tmp/_WL_internal/
#   -> bea_wls9_async_response  bea_wls_internal  uddiexplorer

# 2) 落点（原文上传成功的路径；随机段以实际 ls 为准）
#   .../tmp/_WL_internal/bea_wls_internal/9j4dqk/war/1.txt
#   .../tmp/_WL_internal/uddiexplorer/5f6ebw/war/jspy.jsp
#   .../tmp/_WL_user/_appsdir_hello_war/hnt8u/war/1.txt   # 有用户部署应用时

# 3) 反查 Web 应用绝对路径
find -name file.jsp                                # Linux：用已知应用里的某个 jsp 文件名
for /r c:\ %i in (file*.jsp) do @echo %i           # Windows cmd 递归枚举
# 或查看 .../domains/base_domain/config/config.xml 的部署项确定绝对路径
```

```http
GET /bea_wls_internal/1.txt HTTP/1.1
Host: target:7001

GET /uddiexplorer/jspy.jsp HTTP/1.1
Host: target:7001
```

（`/bea_wls_internal/<文件>`、`/uddiexplorer/<文件>` 的上下文访问是 WebLogic 内置应用名对应的默认上下文；原文证明了上传路径，未附访问落地 JSP 的截图。）

## 变体与关联

- 关联 [[web-java-component-weblogic-wls-wsat-processbuilder-find-war-path-a-txt]]：只有 wls-wsat XMLDecoder 盲执行时，用 ProcessBuilder `find $DOMAIN_HOME ... bea_wls_internal ... echo $ff > $ff/a.txt`，再经 `/bea_wls_internal/a.txt` 回读路径——本卡的 `find` 直接读输出，该卡解决盲执行回读。
- 关联 [[web-java-component-weblogic-consoleapp-webapp-images-jsp-webshell]]：另一条 Web 根落点：用默认静态图片 `login_WebLogic_branding.png` 反查 consoleapp webapp 根，落 images 目录。本卡讲的是 `tmp/_WL_internal` / `tmp/_WL_user` 展开口录与内置应用落点。
- 关联 [[web-java-component-weblogic-cve-2017-10271-xmldecoder-printwriter-jsp-webshell]]、[[web-java-component-weblogic-wls-wsat-jsp-upload-indirect-fetch]]：特定入口下写 bea_wls_internal war 的落盘实现。
- 关联 [[web-java-component-weblogic-t3-deserialization-cve-2015-4852]]：原文拿到命令执行/文件上传的入口（CVE-2015-4852 T3 反序列化，环境 10.3.6）。
- 关联 [[pentest-persistence-java-webroot-discovery-jsp-drop]]：通用 Java webroot 定位（java.exe 路径 / 常见安装目录反推）。
- 变体：`_WL_internal` 下内置应用清单随版本略有差异，ls 后按实际存在的目录任选；用户应用落点换成 `_WL_user/<应用>/<随机>/war`；也可把源文件先放到可达 HTTP 服务再用目标 wget 拉取进 war。

## 检测与防御

- 检测：监控 `<域>/servers/*/tmp/_WL_internal/*/war/` 与 `_WL_user/*/war/` 新增/改动文件（尤其 `.jsp`、`.txt`）；访问日志里 `/bea_wls_internal/<非内置文件>`、`/uddiexplorer/<jsp>` 等异常资源；WebLogic 进程派生 shell 子进程。
- 防御：及时打反序列化补丁（T3 等入口由 `config.xml` 的连接筛选器限制来源）；WebLogic 以最小权限账户运行；对展开口录做文件完整性监控，部署结束后清理多余文件；限制 7001 管理端口的暴露面并启用连接筛选器。
- 边界：war 目录只读或无写权限、内置应用被裁剪、只有盲执行拿不到命令输出（需改用 a.txt 类带外回读）或上下文被网络隔离时失效。
