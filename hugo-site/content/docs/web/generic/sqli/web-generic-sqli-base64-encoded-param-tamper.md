---
id: web-generic-sqli-base64-encoded-param-tamper
title: Base64 编码参数的 SQL 注入：cid=MTE= 解码后拼接，sqlmap 用 base64encode tamper 跑通 MSSQL 报错/内联/时间盲注
type: scenario
domain: web
path: web/generic/sqli
technique: base64-encoded-param-sql-injection
tags:
- sqli
- sqlmap
- tamper
- base64
- encoding
- mssql
- error-based
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V950
  verified_at: '2026-11-18T04:34:09+08:00'
  notes: 已对照原文与图 04-08 核对：cid=MTE=(11) 参数 Base64 解码后拼接，手工 payload 触发 MSSQL 列名 '#39' 无效报错；sqlmap 用 base64encode tamper 跑出 error-based/inline query/time-based blind 三类（后端 MSSQL 2005）并取库名。修正标题：原文该注入点未出现堆叠注入（堆叠发生在另一处 newpass 注入，已由 tamper-chain 卡合并覆盖），标题由“报错/堆叠注入”改为“报错/内联/时间盲注”。dedup 10 候选除自身外均 new，与 AES-CBC 加密参数注入、tamper 链卡非同一链；无受影响版本信息，未设置 affected_versions。
url: /docs/web/generic/sqli/web-generic-sqli-base64-encoded-param-tamper/
draft: false
kb_aliases:
- Base64 参数注入
- MTE= 参数解码
- base64encode.py
- base64 编码值 SQL 注入
- 编码参数 sqlmap tamper
---

## 一句话结论

当接口参数值整体做 Base64 编码传输（如 `cid=MTE=` 即 "11"）时，注入 payload 也必须先 Base64 编码才能到达 SQL 层；对编码后的值提交单引号类 payload 触发 MSSQL 报错（如"列名 '#39' 无效"），再用 sqlmap 内置 `base64encode` tamper 自动编码每个 payload，即可跑出报错/内联/时间盲注并拖库。

## 原理

- 应用把参数先 `Base64Decode(value)` 再拼进 SQL。直接发送 `cid=11'` 会在 Base64 解码阶段就失败或得不到预期明文，必须发送 `Base64Encode("11'")`（即 `MTEn`）才能把单引号送进 SQL。
- 编码本身常被误当作安全措施：Base64 只是传输编码，不是输入校验。解码后的内容没有参数化时，注入照常成立。反过来，Base64 编码后的载荷只含字母数字与 `+/=`，不含引号、空格和 SQL 关键字，天然避开基于明文特征的 WAF/黑名单检测。
- 识别方法：参数值短且以 `=` 或 `==` 结尾（填充），Base64 解码后得到可读文本（本例 `MTE=` → `11`），即可怀疑存在编码层。用在线解码或本地脚本验证。
- 编码后的 SQL 报错会原样带出数据库错误信息（MSSQL：`列名 '#39' 无效`、字符串引号不完整、附近有语法错误），这既证明注入存在，也可用于报错注入取数。
- sqlmap 内置 `tampers/base64encode.py` 会在发送前把 payload 整体 Base64 编码，正好适配该场景；sqlmap 会提示 `changes made by tampering scripts are not included in shown payload content`，显示的仍是编码前的明文 payload。

## 触发条件

- 参数值呈 Base64 特征（字符集 A-Za-z0-9+/、以 = 填充），解码后为业务值。
- 服务端解码后直接字符串拼接进 SQL，且无二次校验/参数化。
- 有报错回显或可观测的布尔/时间差异。
- 仅用于授权测试。

## 利用步骤

1. 抓包观察参数，尝试 Base64 解码，确认编码层与原始值（如 `cid=MTE=` → `11`）。
2. 构造最小 payload（如 `11'`）并 Base64 编码后提交，观察是否出现数据库报错（证明注入、确认 DBMS 类型）。
3. 保存完整请求为 `req.txt`，`-p` 指定注入参数；用 `--tamper=base64encode` 让 sqlmap 自动编码 payload。
4. 指定 `--dbms=mssql`（或按报错推断），必要时限定 `--technique=EBT`，执行 `--dbs` / `--dump`。
5. 注意：若应用的编码层还叠加了 URL 编码、AES、签名等，需按实际链路改写 tamper 或加中转脚本。

## PoC

```bash
# 原始请求：GET /new.aspx?cid=MTE=  (MTE= 是 "11" 的 Base64)
# 手工验证：Base64("11'") = MTEn
#   /new.aspx?cid=MTEn   -> SQL 报错（如 列名 '#39' 无效 / 字符串引号不完整）

# sqlmap：保存原始请求为 req.txt，注入点为 cid，payload 自动 Base64
python sqlmap.py -r req.txt -p cid --dbms=mssql --tamper=base64encode \
  --technique=EBT --batch --dbs
```

本地编码验证：

```python
import base64
print(base64.b64decode("MTE="))          # b'11'
print(base64.b64encode(b"11'").decode()) # MTEn
```

## 变体与关联

- 编码链变体：Base64 后再 URL 编码（需 urlencode tamper 或链式 tamper）、Base64 包 JSON、双重 Base64；应用私有的编码（AES-CBC、Hex）需要用自写 tamper 复现编码链路（见加密参数注入相关卡片）。
- 场景差异：与"WAF 绕过用 base64encode"不同，本场景编码是业务协议的一部分，不编码就无法到达注入点，与 WAF 是否存在无关。
- 同族案例：产品型 Base64 参数注入（如门户/搜索接口把 base64decode 后的值拼进查询）可利用同一方法。
- 关联：报错注入取数、堆叠注入与时间盲注方法见 SQL 注入专题其他卡片。

## 检测与防御

- 开发侧：Base64 只是传输层编码，解密/解码后仍必须参数化查询或严格类型校验；不要把"参数已编码"当作安全边界。
- 检测：参数值高熵/Base64 特征但解码后含引号、SQL 关键字；网关在解码/归一化后再做特征匹配；SQL 错误日志中出现异常列名与引号片段。
- 防御：在网关/框架层增加解码后 WAF 规则；统一参数化；关闭详细 SQL 报错回显。
