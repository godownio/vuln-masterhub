---
id: web-generic-file-upload-siteserver-template-zip-aspx
title: SiteServer CMS 后台站点模板导入 zip：解压后 aspx 落在 SiteFiles/SiteTemplates 可直接执行 GetShell
type: scenario
domain: web
path: web/generic/file-upload
technique: cms-backend-template-zip-extract-webroot-webshell
tags:
- file-upload
- zip-extraction
- cms
- siteserver
- webshell
- aspx
- behinder
- iis
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V883
  verified_at: '2026-11-17T02:05:41+08:00'
  notes: 已对照原文与图41-48核对：后台 系统管理→站点模板管理→导入站点模板→上传压缩包并导入，asp 大马被拦、过墙马无回显、最终 shell.zip 解压到 /SiteFiles/SiteTemplates/shell/shell.aspx 并由冰蝎 v3.0 连接成功；APP_POOL_ID=moonlab 与 SeImpersonatePrivilege 启用亦见截图。未验证点：未复跑；原文未给受影响版本区间，未设 versions；frontmatter 无 sources/source_url。
url: /docs/web/generic/file-upload/web-generic-file-upload-siteserver-template-zip-aspx/
draft: false
kb_aliases:
- 站点模板导入 Getshell
- 导入站点模板 zip 木马
- SiteServer 后台 GetShell
- 冰蝎 aspx 大马 模板导入
- CMS 后台模板 zip 解压落地
- SiteFiles SiteTemplates webshell
---

## 一句话结论

拿到 SiteServer CMS 后台管理员后，在「站点模板管理 → 导入站点模板 → 上传压缩包并导入」上传一个内含 aspx 木马的 zip，服务端解压时不校验包内文件类型，木马落到 Web 可访问的 `/SiteFiles/SiteTemplates/<目录>/<文件>.aspx`，直接访问即可用冰蝎等客户端执行命令。

## 原理

- CMS 的模板/插件导入本质是「上传压缩包 → 服务端解压到固定目录」。若导入流程只校验压缩包本身（或完全不校验内层文件），包内任意后缀文件都会被写到站点目录。
- SiteServer 将模板解压到 `SiteFiles/SiteTemplates/<压缩包对应目录>/`，该目录位于站点根下且 IIS 对 `.aspx` 有脚本映射，因此解压出的 aspx 不是静态文件而是可执行服务端脚本，形成 GetShell。
- 攻击链上的前置条件是后台账号（本案由 SQL 注入拖管理员表 + 找回密码绕过得到），导入功能本身属于管理员正常功能，WAF 通常不对其做强拦截，真正的阻碍是 WebShell 内容特征。
- 免杀层面：明文 asp 大马因内容特征被安全狗拦截；换用「过防火墙」马虽能上传但回显/执行异常；最终使用冰蝎 aspx 加密流量马，请求体为加密二进制、无明文敏感函数特征，才稳定通过并交互。
- 落地的 WebShell 运行在 IIS 应用池身份（如 `APP_POOL_ID=moonlab`），权限通常高于普通用户且常带 `SeImpersonatePrivilege`，可继续 PrintSpoofer 等提权到 SYSTEM。

## 触发条件

- 已获得 SiteServer（或同类的模板/插件导入型 CMS）后台管理员权限。
- 导入功能允许上传 zip 且解压目录位于 Web 根下、未禁用脚本执行。
- WAF 对上传内容有特征检测：需要准备能绕过内容检测的 WebShell（加密流量马、混淆马或白名单内文件）。
- IIS 已配置 aspx 处理程序；目录有写权限。

## 利用步骤

1. 登录后台，进入「系统管理 → 站点模板管理 → 导入站点模板」。
2. 在弹窗选择「上传压缩包并导入」，准备 zip：压缩包内放一个 aspx WebShell（冰蝎/哥斯拉对应类型），保证解压后路径可控（目录名即压缩包内目录名）。
3. 上传并确认导入；若被 WAF 拦截，替换为加密流量马或分片/混淆后的马，直到导入成功。
4. 访问 `http://target/SiteFiles/SiteTemplates/<目录>/<木马名>.aspx` 验证解析；用冰蝎添加该 URL 与连接密码连接。
5. 在 WebShell 中执行 `whoami /priv`、`set` 等确认应用池身份与特权（关注 SeImpersonatePrivilege），随后可上传 PrintSpoofer 等本地提权工具进一步提权。
6. 清理：删除导入的模板目录与压缩包，避免留下持久化痕迹。

## PoC

```text
# 本地准备
shell/
  shell.aspx        # 冰蝎 aspx 马
压缩为 shell.zip

# 后台
系统管理 → 站点模板管理 → 导入站点模板 → 上传压缩包并导入 → shell.zip

# 访问与连接
http://target/SiteFiles/SiteTemplates/shell/shell.aspx
# 冰蝎客户端填 URL + 连接密码，命令执行 whoami /priv
```

## 变体与关联

- 变体：同类 CMS 的「主题/插件/语言包」zip 导入都可能解压到 Web 根；只需替换包内文件名与目标目录。
- 变体：若导入只允许特定后缀，可在 zip 内使用双扩展名、`.aspx;.jpg`、大小写或 IIS 解析特性绕过；也可在包内放 `web.config` 解除执行限制。
- 关联：[[web-generic-file-upload-muyucms-plugin-template-zip-unzip-webshell]]、[[web-generic-file-upload-emlog-template-zip-header-php-rce]]、[[web-generic-file-upload-pluck-cve-2022-26965-theme-zip-info-php-rce]]（其他 CMS 的模板 zip 解压 GetShell，机制相同）。
- 关联：[[web-generic-sqli-mssql-bitnot-negation-type-error-safedog]]、[[web-generic-auth-password-recovery-blank-security-answer-plaintext]]（本案获得后台账号的前置链）。

## 检测与防御

- 修复：导入压缩包时对解压后的每个文件做扩展名/内容校验，拒绝脚本后缀；把模板目录移出 Web 根或设为不可执行（IIS 处理程序移除 aspx 映射）；导入前要求签名/哈希白名单。
- 加固：后台导入功能加二次确认与审计；WAF 对 zip 上传后的解压落地做文件监控；限制 Web 目录写入权限，应用池使用低权限账号并禁用 SeImpersonate 可利用面。
- 检测：监控 `SiteFiles/SiteTemplates/` 下新增的 aspx/ashx 等脚本文件；监控后台短时间内「导入模板 → 访问新脚本」行为；IIS 日志中出现模板目录下脚本的 POST 请求。
