---
id: web-generic-auth-ldap-blind-wildcard-attribute-username-enumeration
title: LDAP 登录注入（密码后置比较场景）：objectclass/属性名 fuzz + 通配符布尔盲注 mobile/email + 笛卡尔积枚举用户名
type: scenario
domain: web
path: web/generic/auth
technique: ldap-blind-wildcard-attribute-username-enumeration
tags:
- ldap
- injection
- blind
- enumeration
- wildcard
- sso
- auth
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1280
  verified_at: '2026-12-15T01:56:35+08:00'
  notes: 已对照原文及全部 14 张图核对：img01/02 的 username=*)(objectclass=*&password=123 两种回显（用户已被禁用/用户名不存在）、img03 admin)(%26&password=123 → 用户名密码不匹配、img07 admi*) 命中、img08 objectclass=top 命中、img09 属性 fuzz 结果 cn/mail/name/gender/mobile/usertype/countryCode/description/displayName、img10 AD ObjectClass User(SUP organizationalPerson)、img11 objectClass=person 属性（必设 cn/sn，可选 userPassword 等）、img12 mobile 盲注 152*、img13 email 盲注 zhen*、img14 笛卡尔积用户名枚举流程图均与卡片一致；原文未 fuzz 到 password、无组件版本未设 affected_versions、无 CVE；dedup 仅自身 duplicate，两个 related 卡（filter-wildcard-attr-enum-spray 为通配符登录绕过+attr 参数注入+喷洒；octetstring-orderingmatch 为 userPassword 字节盲注）与本源不同，dedup_review 成立；无 sources；domain=web 等于 path 第一段；无比赛名；未验证点：笛卡尔积枚举 1w+ 用户为原文测试结果，未复现
url: /docs/web/generic/auth/web-generic-auth-ldap-blind-wildcard-attribute-username-enumeration/
draft: false
kb_aliases:
- LDAP 布尔盲注
- LDAP filter 注入盲注
- objectclass fuzz
- LDAP 属性名枚举
- 通配符盲注 mobile email
- 笛卡尔积枚举 LDAP 用户名
- SSO LDAP 注入
---

## 一句话结论

当 SSO/登录页把 `username` 未转义拼进 LDAP filter（原文黑盒推断为 `(&(USER=$username)(objectclass=xxx))`，密码是取出条目后另行比较，不在 filter 里）时，虽然不像「filter 含密码」那样能直接万能登录，但仍可用 `admin)(&`（响应从"用户名不存在"变为"用户名密码不匹配"确认注入）、`admin)(objectclass=top`、`admin)($str=*` 这类 payload 盲 fuzz 出对象类与属性名，再用 `username=admin)(mobile=152*&password=123` 式通配符按"用户名不存在/用户名密码不匹配"的布尔差异逐字符盲注出手机号、邮箱等属性，并用通配符 + 字符集笛卡尔积把全部用户名枚举出来。

## 原理

- **LDAP filter 语法**：`(attribute=value)` 是一个过滤器；逻辑与 `(&(f1)(f2)...)`、或 `(|(f1)(f2)...)`、非 `(!(f))`；`(&)` 为绝对真（Absolute TRUE）、`(|)` 为绝对假；`*` 是通配符；默认 DN 与属性值大小写不敏感。LDAP 是树形目录（dn/dc/ou/cn），条目必须带 objectClass，对象类有继承层级（如 top→person→organizationalPerson→user）。
- **注入原理**：
  - 无逻辑操作符 `(attribute=$input)`：`$input=value)(injected_filter` 得到 `(attribute=value)(injected_filter)`。OpenLDAP 只执行第一个过滤器（忽略闭合后的部分）；ADAM 不允许两个过滤器 → 仅对 OpenLDAP 有效。
  - 带逻辑操作符 `(&(attribute=$input)(second_filter))`：注入 `value)(injected_filter` 得到 `(&(attribute=value)(injected_filter))(second_filter)`；OpenLDAP 从左到右处理、忽略第一个过滤器闭合后的字符，部分 LDAP 客户端组件会丢弃第二个过滤器，仍可注入。
  - 经典万能密码：`$username = admin)(&)(` → `(&(USER=admin)(&))((PASSWORD=$pwd))`，`(&)` 绝对真让密码过滤器失效，登录通过（前提：密码在 filter 里）。
- **本例的 filter 形态与 oracle**：注入 `username=admin)(%26&password=123`（`%26`=`&`，即 `admin)(&`）后响应为"用户名密码不匹配"而非"用户名不存在"，说明 `username` 可控且 filter 已匹配到 admin 条目，但密码是在取回条目后另比较——因此不能直接登录绕过，只能做布尔盲注：条件为真 → 命中条目 → 返回"用户名密码不匹配"；条件为假 → 返回"用户名不存在"。
- **属性/对象类 fuzz（存在性 oracle）**：
  - `username=admin)(objectclass=$str`：往 filter 追加 `(objectclass=$str)` 条件，按回显差异判断 admin 条目有哪些 objectClass（原文 fuzz 出 person、user）。
  - `username=admin)($str=*`：追加 `($str=*)` 条件（"某属性存在"），按回显差异判断条目上有哪些属性（原文 fuzz 出 cn、mail、name、gender、mobile、usertype、countryCode、description、displayName 等）。
  - 结合继承链（user ← organizationalPerson ← person ← top；person 必设 cn/sn，可选 userPassword 等）推断可注入的属性；原文未能 fuzz 到 password 属性，故不能直接取口令。
- **通配符盲注属性值**：`username=admin)(mobile=1*&password=123` 逐位追加字符（`1`→`15`→`152`…），利用布尔 oracle 逐字符还原 mobile，邮箱同理（`mail=zhen*` 等）；LDAP 属性比较默认大小写不敏感，所以字母无需区分大小写。
- **用户名枚举（通配符 + 笛卡尔积）**：收集 username 对 SSO 很重要。直接按字典穷举是指数级；改用宽松遍历——维护已确认前缀列表，对「前缀 + 字符集每个字符 + `*`」询问存在性，存在则再验证精确值并存入新前缀列表，循环直到无新增（流程图：笛卡尔积(list,charset)→带通配符的 list*→遍历→验证→本地存储 username→并入 list_new）。原文用此思路枚举出约 1 万多个用户（多为测试账号）。

## 触发条件

- Web 应用（SSO 登录/用户查询）用 LDAP/OpenLDAP 作后端，且把 username 等输入未按 RFC 4515 转义直接拼进 filter（至少可控 `)(`、`&`、`*` 等字符）；
- 响应可区分「用户名不存在」与「用户名密码不匹配」（或存在其他布尔差异）；
- 应用使用 filter 中的用户名匹配返回条目、再单独比较密码（密码不在 filter 里）；
- 绑定/查询账号对目标属性有读/比较权限；接口无频率限制。

## 利用步骤

1. 探测注入点：`username=*)(objectclass=*`、`username=admin)(&`（URL 编码 `&` 为 `%26`）等，观察回显是否由"用户名不存在"变为"用户名密码不匹配"。
2. 推断 filter 结构：若注入后仍提示密码不匹配（命中条目）而非直接登录成功，说明密码是后置比较、filter 仅含用户名/objectClass。
3. fuzz objectClass：`username=admin)(objectclass=person`、`...objectclass=user`、`...objectclass=top`，按回显差异得出对象类；沿继承链（top→person→organizationalPerson→user）找可用属性。
4. fuzz 属性名：`username=admin)($str=*` 批量跑属性字典（cn/mail/mobile/gender/description/displayName 等），回显变化的即存在该属性。
5. 盲注属性值：`username=admin)(mobile=<前缀><候选>*&password=123`，按布尔 oracle 逐字符推进（先数字集后字母），得到手机号；同法注出邮箱等。
6. 枚举用户名：用通配符 + 字符集笛卡尔积做前缀 BFS（见 PoC 伪代码），把 SSO 用户列表拖出。

## PoC

```text
# 1) 注入点确认（注意 URL 编码：& -> %26）
username=*)(objectclass=*&password=123      -> 用户已被禁用 / 差异回显
username=admin)(%26&password=123            -> 用户名密码不匹配（成功命中条目）

# 2) fuzz objectClass / 属性名
username=admin)(objectclass=person
username=admin)(objectclass=user
username=admin)(mobile=*

# 3) 通配符布尔盲注
username=admin)(mobile=15*&password=123
username=admin)(mail=zhen*&password=123
```

```python
# 6) 通配符 + 笛卡尔积枚举用户名（按原文流程图化简）
def exists(cond):                     # cond 如 'a*'，走 username=a* 的布尔回显
    ...
prefixes, done = [''], []
while prefixes:
    nxt = []
    for p in prefixes:
        for c in charset:
            if exists(p + c + '*'):
                if exists_exact(p + c):   # 去掉通配符再问一次
                    done.append(p + c)
                nxt.append(p + c)
    prefixes = nxt
print(done)
```

无完整脚本（原文仅给脚本运行输出与流程图）。

## 变体与关联

- 关联：[[web-generic-auth-ldap-filter-wildcard-attr-enum-spray]]（`*` 通配符直接登录绕过 + attr 参数任意属性枚举 + 域外密码喷洒；本卡针对 filter 仅含用户名、密码后置比较的布尔盲注与用户名枚举）。
- 关联：[[web-generic-auth-ldap-octetstring-orderingmatch-userpassword-extract]]（userPassword 为 Octet String，用 octetStringOrderingMatch 逐字节盲注口令哈希）。
- 变体：`objectclass=*`、`(!(objectclass=xxx))` 等逻辑构造；属性值可用 `substrings` 生成 `*` 组合。
- 边界：filter 已按 RFC 4515 转义（`\2a \28 \29 \5c`）或属性名白名单；统一登录错误提示；ADAM 拒绝多过滤器；AD 对匿名/低权查询属性 ACL 严格；接口限速。

## 检测与防御

- 检测：登录参数出现 `)(`、`(|`、`(&`、`objectclass=`、通配符 `*`、`%26` 拼接等 LDAP filter 特征；同一账号/来源大量逐字符递增的请求（盲注特征）。
- 防御：按 RFC 4515 转义所有进入 filter 的输入（PHP `ldap_escape($s, '', LDAP_ESCAPE_FILTER)`），或参数化/白名单；统一"用户名或密码错误"文案与响应时序；限制登录尝试频率；绑定账号最小权限、敏感属性加 ACL。
