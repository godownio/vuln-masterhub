---
id: web-generic-auth-static-captcha-image-pool-md5-lookup
title: 静态验证码图片池绕过：全量取回图片建 md5→答案映射表，按当前图片 md5 查表作答
type: scenario
domain: web
path: web/generic/auth
technique: static-captcha-image-pool-md5-lookup
tags:
- web
- auth
- captcha
- md5
- enumeration
- bypass
severity: low
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1280
  verified_at: '2026-12-15T01:50:17+08:00'
  notes: 已对照原文核对：原文 0x05『验证码数量有限』即静态图片池可全部取回算 md5 绕过，卡片结论/原理/步骤与之一致，并注明 12306 先例；原文未给具体站点与 PoC，卡片已标注『无实测 PoC』；7 张图（两张统计柱状图、客户端生成验证码抓包/HTML、PHP isset 空验证码源码、短信接口明文回显）与卡片/跳过项对应；原文无组件版本未设 affected_versions；无 CVE；无 sources 字段；domain=web 等于 path 第一段；无比赛名；skipped 引用的 23 张覆盖卡均存在
url: /docs/web/generic/auth/web-generic-auth-static-captcha-image-pool-md5-lookup/
draft: false
kb_aliases:
- 静态验证码池
- 验证码数量有限
- 验证码图片 md5 查询
- 固定验证码图片
- 验证码池枚举
---

## 一句话结论

当验证码不是每次动态生成、而是取自一批**静态图片**时，图片数量有限且同一图片会反复出现；把整个图片池取回、逐张计算 md5 并预先识别（OCR 或人工）得到「md5 → 文本答案」映射表，之后对当前验证码图片算 md5 查表即可自动得到正确答案，验证码的人机区分作用失效。

## 原理

- 动态验证码每次生成噪声不同、字节不同，只能逐次识别；而静态图片池的每张图片字节固定，md5 是图片内容的唯一指纹。
- 池子有限意味着「一次性标注」成本很低：只需把池中每张图识别一次（人工或 OCR），即可长期查表；识别成本从「每次请求」降为「每个池元素」。
- 攻击时只要能拿到当前页面显示的验证码图片字节（`<img src>`、接口返回 base64 或图片地址），求 md5 就能在表中找到答案，无需在线识别。
- 原文提到此前 12306 归属此类：验证码图片为固定集合，可枚举。

## 触发条件

- 验证码图片为静态文件（不是每次动态渲染），相同图片在不同会话/时间重复出现；
- 可获取验证码图片字节并可枚举/采集图片池（URL 规律、目录可列、接口参数可枚举）；
- 图片答案可被一次性识别（OCR 或人工）并离线建表。

## 利用步骤

1. 多次刷新验证码，比较图片 URL 与字节（md5），若重复出现即判断为静态图片池。
2. 按 URL 规律/参数/目录枚举整个图片池，全部下载并计算 md5。
3. 对每张图人工或 OCR 标注文本答案，建立 `md5 → answer` 字典（一次性的）。
4. 攻击请求时取当前验证码图片字节→md5→查表得答案，随登录/操作请求提交。
5. 结合口令爆破、撞库等完成后续攻击。

## PoC

```python
import hashlib, requests
# 1) 离线建表：对该图片池里的每张图标注一次
pool = {hashlib.md5(open(p, 'rb').read()).hexdigest(): label
        for p, label in labeled_pool_images}          # 人工/OCR 标注结果
# 2) 在线使用：当前验证码图片 -> md5 -> 查表
img = requests.get(captcha_url, cookies=c).content
answer = pool[hashlib.md5(img).hexdigest()]
requests.post(login_url, data={'user': user, 'pass': pw, 'captcha': answer}, cookies=c)
```

无实测 PoC（原文只有思路与案例统计，未给具体站点）。

## 变体与关联

- 变体：验证码答案由固定映射（图片文件名/参数即答案）或字符集很小的静态图；也可先对池图片做分类再查表。
- 关联：[[web-generic-auth-captcha-ocr-username-enum-bruteforce]]（动态验证码每次 OCR）、[[web-generic-auth-captcha-parameter-controlled-universal-code]]（验证码可预测/万能码）、[[web-generic-auth-captcha-client-refresh-session-reuse]]（同一验证码复用）。
- 边界：验证码每次动态生成（噪声/颜色随机）、一次一图不复用、图片池巨大时，查表不成立。

## 检测与防御

- 检测：同一图片 md5 跨会话重复出现；短时间内大量枚举验证码图片；验证码接口高并发拉取。
- 防御：动态随机生成验证码、加扭曲/噪声；每次校验后销毁并要求重新获取；限制请求频率；验证码与答案一次性绑定。
