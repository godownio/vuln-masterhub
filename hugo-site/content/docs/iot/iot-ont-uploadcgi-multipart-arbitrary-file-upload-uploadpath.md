---
id: iot-ont-uploadcgi-multipart-arbitrary-file-upload-uploadpath
title: 某系列光猫 uploadfile.htm.cgi/uploadcgi.cgi 任意文件上传：multipart 只校验请求头不校验文件类型，uploadpath 参数决定落盘目录
type: scenario
domain: iot
path: iot
technique: ont-cgi-uploadcgi-multipart-arbitrary-file-write
tags:
- iot
- router
- gateway
- ont
- cgi
- file-upload
- arbitrary-file-write
- firmware
- embedded
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1498
  verified_at: '2026-12-22T01:45:40+08:00'
  notes: 已对照原文全文核对：loadfile.cgi 输出表单 action=../cgi-bin/uploadfile.htm.cgi enctype=multipart/form-data，字段 uploadfile/uploadpath(默认 /var/)/submit；uploadfile.htm.cgi 调起编译好的 ELF uploadcgi.cgi；入口判断 POST 与 loc_400A74 检查 CONTENT_TYPE(multipart/form-data)、REQUEST_METHOD、CONTENT_LENGTH、UPLOADPATH；未对文件类型/后缀做限制，uploadpath 决定落盘目录，原文以 test.html 写入 /var/WEB-GUI/ 演示。原文抓包未含 boundary 分隔行，卡内已注明按标准 multipart 补全。外链图已失效，卡片不依赖图内细节。原文未给固件版本，affected_versions 未设为合理。已移除指向不存在草稿卡的链接。dedup 仅自身命中，其余 related(其他产品上传 CGI)，非同链。未复现 PoC。
url: /docs/iot/iot-ont-uploadcgi-multipart-arbitrary-file-upload-uploadpath/
draft: false
kb_aliases:
- 光猫 uploadcgi.cgi 任意文件上传
- uploadpath 参数任意目录写入
- uploadfile.htm.cgi 上传
- CGI ELF multipart 文件上传未校验类型
---

## 一句话结论

某系列光猫 `loadfile.cgi` 渲染的上传表单把 multipart 数据提交到 `/cgi-bin/uploadfile.htm.cgi`，由编译好的 ELF CGI `uploadcgi.cgi` 处理；它只校验 `REQUEST_METHOD`、`CONTENT_TYPE`、`CONTENT_LENGTH` 等请求头，对文件类型/后缀/内容不做限制，落盘目录又由同请求的 `uploadpath` 参数决定，因此可把任意内容文件写到设备任意目录（原文把 test.html 写到了 `/var/WEB-GUI/`）。

## 原理

- **入口**：`loadfile.cgi` 输出上传表单：`<form method="post" action="../cgi-bin/uploadfile.htm.cgi" enctype="multipart/form-data">`，字段 `uploadfile`（file）+ `uploadpath`（默认 `/var/`）+ `submit`。
- **处理器**：`uploadfile.htm.cgi` 调用 `uploadcgi.cgi`——后者是编译好的 ELF CGI（非脚本）。逆向入口：判断是否 POST，不是则返回“没有找到方法”并退出；是则进 `loc_400A74` 判断 `CONTENT_TYPE` 是否 `multipart/form-data`，并对 `REQUEST_METHOD`、`CONTENT_LENGTH`、`UPLOADPATH` 做一系列检查，之后直接按 multipart 解析 filename 与文件内容，按 `uploadpath` 落盘。
- **没有类型限制**：原文分析未发现对文件类型/扩展名/内容的限制（“程序并没有对文件类型做任何的限制，uploadcgi.cgi 只是判断是否为 POST 包而已，判断了一些 header 类型”）。
- **为什么成立**：`uploadpath` 未做白名单/规范化，filename 也未过滤，所以任意目录可写——包括 Web 根 `/var/WEB-GUI/`；再结合同设备的 CGI 命令执行点（把 sh 写进可执行目录）可升级为 RCE。

## 触发条件

- 目标为该套 CGI 管理面的光猫/家庭网关，Web 管理面可达、`/cgi-bin/uploadfile.htm.cgi` 可访问（原文源码未提鉴权）。
- 攻击者能发送 `Content-Type: multipart/form-data` 的 POST，并可控 `uploadpath`。

## 利用步骤

1. 访问 `loadfile.cgi` 页面，确认表单与实际 `uploadfile.htm.cgi` 路径。
2. 构造 multipart POST：`uploadfile` 字段放任意文件名与内容，`uploadpath` 填目标目录（如 `/var/WEB-GUI/`）。
3. 发送后看响应/页面提示上传成功；必要时直接 GET 上传文件确认。

## PoC

```http
POST /cgi-bin/uploadfile.htm.cgi HTTP/1.1
Host: <gateway>
Content-Type: multipart/form-data
Content-Length: <n>

Content-Disposition: form-data; name="uploadfile"; filename="test.html"
Content-Type: text/html

<任意内容>
Content-Disposition: form-data; name="uploadpath"

/var/WEB-GUI/
Content-Disposition: form-data; name="submit"

submit
```

（原文抓包只给出各段 `Content-Disposition`，未回显带 boundary 的分隔行；按标准 multipart 格式补全分隔行即可。）

## 变体与关联

- **用途**：任意目录写文件 → 覆盖 Web 静态页/挂马，或把 sh 写入目录后由同设备 CGI 执行点触发，成为 RCE。
- **其它设备 upload CGI 对照**：[[iot-cisco-rv34x-unauth-upload-cgi-mv-login-xss]]、[[iot-cisco-rv34x-upload-cgi-fileparam-command-injection-cve-2020-3451]]、[[web-generic-file-upload-gestioip-upload-cgi-filename-overwrite-webshell]]。
- **配套**：同系列设备 telnet.cgi 的 InputCmd 命令执行点（写 .sh 后执行）、[[iot-ont-password-cm-cgi-unauth-credential-read-reset]]（拿后台）。

## 检测与防御

- **检测**：POST `/cgi-bin/uploadfile.htm.cgi` 且 `uploadpath` 非允许目录、filename 带脚本/可执行后缀或内容可疑；Web 目录出现新文件；`uploadcgi.cgi` 访问日志异常。
- **防御**：后缀白名单（仅图片等）、随机化文件名、固定并规范化落盘目录、接口加鉴权；Web 内容目录（如 `/var/WEB-GUI`）只读挂载。
