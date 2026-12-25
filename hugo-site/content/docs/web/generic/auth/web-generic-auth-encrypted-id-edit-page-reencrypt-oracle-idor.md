---
id: web-generic-auth-encrypted-id-edit-page-reencrypt-oracle-idor
title: 加密 ID 参数越权：用未加密的修改页把明文 id 自动转换成密文，批量枚举查看他人预约信息
type: scenario
domain: web
path: web/generic/auth
technique: encrypted-idor-edit-page-reencrypt-oracle
tags:
- web
- auth
- idor
- broken-access-control
- encrypted-parameter
- enumeration
- business-logic
- pii
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V943
  verified_at: '2026-11-18T02:03:28+08:00'
  notes: 已对照原文与图01-10核对：详情接口 openid/userid 为 base64 密文（解码后仍为加密串），删除请求明文 id=508210&openid=23473750，修改页 GET 明文 id=218306&appid=23067&openid=23473750，将 appid 改为 508210 后响应隐藏域 appid=bHbAaV/RKkh4cC9O/zZvMZUVnWA==（与详情请求中的加密 openid 相同，证实为服务端加密 oracle），图09 脚本遍历 range(1000,8198)、图10 Intruder 替换后返回他人手机号等 PII。已按截图把结论中的参数名修正为 openid（原文称 id）。dedup 候选均 related（动态密钥前端加密卡、openid 两段式越权卡），非同链。未验证点：未复跑；原文未声明系统/版本，未设 versions；frontmatter 无 sources。
url: /docs/web/generic/auth/web-generic-auth-encrypted-id-edit-page-reencrypt-oracle-idor/
draft: false
kb_aliases:
- 加密参数 IDOR
- 修改页加密转换器
- appid 替换生成密文
- base64 再加密参数越权
- 预约系统越权遍历
- 服务端加密 oracle
---

## 一句话结论

预约系统详情接口的 `openid`（原文称 id 参数，截图为 openid）/`userid` 做了 base64 后再加密，直接替换无法伪造；但删除接口使用明文 6 位 id，修改预约页的 GET 请求同样使用明文 `id`/`appid`，把 `appid` 改成目标 id 后，服务端返回的编辑表单会在隐藏域中给出该 id 对应的密文——相当于一个免费的加密转换器；批量跑一遍数字区间收集密文，再回填详情接口即可越权遍历查看他人预约信息（姓名、手机号、时间等）。

## 原理

- **加密标识不等于授权**：详情接口按客户端传入的对象标识定位记录，只校验登录态，不校验记录归属；把标识加密只是让攻击者暂时无法构造其他对象的值，业务层的越权缺口仍然存在。
- **系统内存在明文标识入口**：删除预约请求直接携带明文 `id=508210&openid=23473750`，修改按钮请求携带明文 `id`/`appid`/`openid`。这暴露了标识空间（6 位数字、可枚举）。
- **修改页自带加密能力**：请求修改页时服务端按传入的 `appid` 查询记录并渲染表单，表单隐藏域 `appid/userid/openid` 的值是加密后的字符串。把 `appid` 换成任意目标 id，响应里就得到该 id 的合法密文——加密逻辑在服务端执行，攻击者不需要知道算法或密钥。
- **为什么能批量**：`appid` 是可枚举数字；遍历区间逐个请求修改页、正则提取隐藏域密文，即得到一批合法加密标识；再把这些密文填入详情/查看接口，服务端解密后按 id 查询并返回他人数据，越权即成立。
- **同类思路**：任何“输入明文标识 → 响应中返回对应密文/带密文的页面”的功能（修改、打印、导出、分享、二维码生成、短链还原）都可充当加密 oracle。

## 触发条件

- 存在按客户端标识返回数据的接口（详情、预约记录等），且只校验登录、不校验归属。
- 标识参数经过 base64+加密，但同一系统另有使用明文标识的接口或页面，且该页面会把标识的密文回显给前端。
- 标识为可枚举的数字（如 6 位 id）。

## 利用步骤

1. 正常提交预约，打开“我的预约”详情抓包：`openid`、`userid` 为 base64 串，解码后仍是无法理解的加密串；直接替换为另一条记录的密文无法得到他人数据。
2. 遍历功能点：删除预约请求使用明文 `id`（6 位数字）；点击“修改”时的请求为 `?id=<明文>&appid=<明文>&openid=<明文>&type=mod`。
3. 把修改页请求的 `appid` 改为目标 id 并重放，响应 HTML 的表单隐藏域中出现该 id 的加密 `appid`（以及加密 `userid`/`openid`）。
4. 写脚本遍历 id 数字区间，逐个请求修改页，用正则提取隐藏域中的 base64/加密串，汇总成字典。
5. 对详情接口用 Burp Intruder 以该字典替换加密参数发起请求，响应中返回他人预约的姓名、手机号、预约时间等信息，越权完成。

## PoC

```http
# 1) 修改页用明文 appid，把 appid 改成目标记录 id
GET /<app>/<path>?id=218306&appid=<target_id>&openid=23473750&type=mod HTTP/1.1
Host: <target>
Cookie: <登录态>

# 2) 响应 HTML 中出现该 id 对应的密文隐藏域
<input type="hidden" id="userid" name="userid" value="<加密userid>" />
<input type="hidden" id="appid"  name="appid"  value="<目标id的加密串>" />
<input type="hidden" id="openid" name="openid" value="<加密openid>" />
```

```python
# 批量收集密文（按原文脚本逻辑重建，id 区间与参数名以目标为准）
import re, requests
enc = []
for i in range(1000, 8198):
    url = f"http://<target>/<path>?id=218306&appid=50{i}&openid=23473750&type=mod"
    r = requests.get(url, headers={"User-Agent": "Mozilla/5.0"}).text
    m = re.findall(r'id="appid"[^>]*value="([A-Za-z0-9+/=]+)"', r)
    if m:
        enc.append(m[0])
open("enc_ids.txt", "w").write("\n".join(enc))
```

原文用 Burp Intruder 将收集到的加密 appid 逐个回填详情请求，大量 200 响应中出现他人手机号等 PII；账号与真实数据已脱敏。

## 变体与关联

- 与 `code-analysis-reverse-dynamic-key-encrypted-api-idor` 不同：那张卡需要在 DevTools 里逆向/固定前端加密密钥并复用页面函数；本卡完全不需要理解加密算法，只借服务端的明文入口把 id “洗”成密文。
- 与 `web-generic-auth-idor-openid-leak-enumerable-query-chain` 不同：那张卡是先用可遍历接口泄露不可枚举的 openid；本卡是把可枚举明文 id 转成加密参数。
- 其他加密 oracle 载体：打印/导出/分享/编辑页面、附件下载链接生成、二维码/短链、绑定手机号的回显页面等。
- 如果明文入口不存在，则退化为前端加密逆向（动态密钥固定、JS 加密函数复用）或 base64/弱加密直接伪造。

## 检测与防御

- 服务端对每个对象级接口做归属校验：以会话用户为准查询记录，禁止仅凭客户端参数定位任意记录。
- 不要把“标识加密/不可猜”当作访问控制；加密只保证传输/展示层混淆。
- 避免在响应中返回任意给定标识的加密形式；对使用明文的接口（删除、修改入口）同样做归属校验与频率限制。
- 审计日志监测同一账号短时间内大量不同标识的详情访问与修改页请求。
