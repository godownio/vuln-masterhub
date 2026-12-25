---
id: web-generic-file-upload-swf-active-content-upload-stored-xss
title: SWF 活动内容上传导致同源存储型 XSS（CVE-2017-5494）：低权限用户在头像/评论处上传自造 SWF，被站点 Flash 播放器加载时 getURL("javascript:alert(1)") 执行
type: scenario
domain: web
path: web/generic/file-upload
technique: swf-upload-active-content-stored-xss
affected_versions: 6.8.4（原文：该版本允许普通用户在设置头像或评论时上传 SWF；更新版本已将 SWF 上传权限限制为 admin）
tags:
- web
- xss
- file-upload
- swf
- flash
- stored-xss
- active-content
- cve-2017-5494
cve:
- CVE-2017-5494
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1524
  verified_at: '2026-12-22T10:56:45+08:00'
  notes: 已对照原文核对：低权限用户在头像/评论上传自造 SWF、站点 Flash 播放器加载、反编译 FLA 后在帧动作加 getURL("javascript:alert(1)")、fscommand 仅本地有效、6.8.4 复现流程（注册普通用户+评论上传+预览）及更新版本将 SWF 上传权限限制为 admin 的修复表述均与原文一致；产品名按匿名化要求未写入卡片且 grep 无残留；4 张外链图未本地化，卡不依赖图内独有细节；affected_versions 6.8.4 与原文明确表述一致。
url: /docs/web/generic/file-upload/web-generic-file-upload-swf-active-content-upload-stored-xss/
draft: false
kb_aliases:
- SWF 上传 XSS
- swf 文件上传 存储型 XSS
- CVE-2017-5494
- SWF 马 getURL
- flash 文件上传 XSS
- 头像/评论上传 SWF
- SWF active content upload
---

## 一句话结论

当站点允许低权限用户上传 SWF 文件（头像、评论附件等）并由页面里的 Flash 播放器加载时，攻击者可上传自己构造的 SWF（反编译后在帧动作里加 `getURL("javascript:alert(1)")`），在同源页面播放/预览时执行 JS，形成存储型 XSS（CVE-2017-5494，原文受影响版本 6.8.4；更新版本已把 SWF 上传权限限制为 admin）。

## 原理

- **SWF 是可执行的活动内容**：传统 Flash XSS 是读服务器上已有的 SWF、找其中被输入参数污染的 sink；这里攻击者可以上传任意 SWF，等于完全控制其中的 ActionScript 代码，作者认为它「更像一个命令执行点」而不只是 XSS。
- **getURL 调 JavaScript**：AS2 的 `getURL("javascript:...")` 会把 URL 交给浏览器打开，`javascript:` 伪协议在宿主页面上下文执行；AS3 有 `navigateToURL` 等新函数但 getURL 仍可用。`fscommand()` 能执行命令但只在本地有效，不适合 Web 场景。
- **为什么成立**：上传点（头像/评论）未限制普通用户上传 `.swf`，且站点把 SWF 放在同源可访问位置并由 Flash 播放器播放/预览——SWF 执行时与页面同源，`getURL("javascript:...")` 的 JS 在当前站点源执行，可读取非 HttpOnly Cookie、发起同源请求。
- **漏洞本质是上传权限**：原文的修复（更新版本）只是把 SWF 文件上传权限设为 admin，而不是修改播放器。

## 触发条件

- 站点允许普通/低权限用户上传 SWF 文件（头像、评论附件、富文本附件等），且对上传内容不做 SWF 清洗/重编码；
- 上传后的 SWF 位于同源可访问路径，并被页面里的 Flash 播放器加载/预览（或可诱导他人打开）；
- 浏览器/环境仍能运行 Flash（旧浏览器 + Flash 插件；现代浏览器默认禁用 Flash，主要影响遗留系统）；
- 页面 CSP 未阻止 `javascript:` 导航。

## 利用步骤

1. 确认上传点允许 `.swf`（如头像上传、评论附件上传），且上传后能被播放/预览。
2. 取一段正常 SWF，用反编译工具（SWFScan、swfdump、闪客精灵等）导出为 FLA。
3. 用 Flash 制作软件打开 FLA，在帧上添加动作脚本：
   ```actionscript
   getURL("javascript:alert(1)");
   ```
   （也可反编译后直接在 SWF 中插入恶意代码。）
4. 重新导出为 SWF，通过上传点上传（原文在评论上传处上传）。
5. 触发播放/预览（原文评论后预览该文件），页面弹出 alert，确认存储型 XSS；可替换为窃取 Cookie/发起同源请求的 JS。

## PoC

```actionscript
getURL("javascript:alert(1)");
```

原文复现流程：安装受影响版本 6.8.4 → 注册普通用户（原文在数据库中强制完成邮箱认证）→ 在评论上传处上传构造好的 SWF → 预览该文件 → 弹窗。

说明：原文未给出完整 FLA/SWF 样本文件，且正文 4 张图片为外链未本地化；步骤按正文文字整理。

## 变体与关联

- 变体：payload 可用 `javascript://...%0aalert(1)` 等注释换行形式或 `data:text/html,...`（见 [[web-generic-xss-flash-as2-as3-geturl-externalinterface-asfunction-payloads]]）；AS3 可用 `navigateToURL`。
- 变体：若站点把 SWF 作为附件但不自动播放，需要诱导受害者打开/预览。
- 关联：[[web-generic-file-upload-svg-inline-script-stored-xss]]（同为「活动内容上传 → 同源存储型 XSS」：SVG 内联脚本）；[[web-generic-xss-flash-swf-parameter-injection]]（攻击者不能替换 SWF 时用参数注入的 Flash XSS）。
- 边界：Flash 已停止支持、现代浏览器默认禁用；服务端对 SWF 重编码/剥离脚本、限制 SWF 上传为管理员、CSP 阻止 `javascript:` 导航、或把上传内容放到独立沙箱域时失效。

## 检测与防御

- 防御：不允许低权限用户上传 SWF（原文修复即把 SWF 上传权限限制为 admin）；上传内容重编码/清洗；把用户上传内容放到独立沙箱域；CSP 禁止 `javascript:` 导航；逐步移除 Flash。
- 检测：上传目录出现 `.swf` 文件（尤其来自普通用户头像/评论）；SWF 反编译含 `getURL`/`navigateToURL` + `javascript:`；页面出现用户上传的 SWF 播放。
