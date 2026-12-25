---
id: web-generic-xxe-waf-prolog-whitespace-padding-bypass
title: XXE WAF 绕过：在 <?xml 声明内插入大量空白，把 DOCTYPE/实体推出只解析文档开头的 WAF 检测窗口
type: scenario
domain: web
path: web/generic/xxe
technique: xxe-waf-prolog-whitespace-padding-bypass
tags:
- web
- xxe
- waf-bypass
- xml
- whitespace
- padding
- prolog
- parser-differential
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-18'
verification:
  verified_by: V1364
  verified_at: '2026-12-18T14:42:59+08:00'
  notes: 已对照原文全文与img01-02核对：WAF只解析文档开头、XML声明内插入约100500个空格把DOCTYPE推出检测窗口的原理与PoC结构一致；原文无受影响版本与CVE。
url: /docs/web/generic/xxe/web-generic-xxe-waf-prolog-whitespace-padding-bypass/
draft: false
kb_aliases:
- XXE WAF 空白填充绕过
- XML 声明插入大量空格绕过 WAF
- XML prolog padding 绕 WAF
- WAF 只解析文档开头绕过
- 100500 空格 XXE
---

## 一句话结论

一些 WAF 为省开销只解析 XML 文档开头的固定长度片段；在 `<?xml` 与 `version="1.0"` 之间插入大量空白（示例约 100500 个空格）把 `<!DOCTYPE>`/`<!ENTITY>` 推到 WAF 的解析窗口之外，WAF 看不到特征串而放行，真正的 XML 解析器按规范忽略多余空白、照常展开外部实体。

## 原理

- XML 声明语法 `XMLDecl ::= '<?xml' VersionInfo EncodingDecl? SDDecl? S? '?>'` 中，`<?xml` 之后、`version` 之前必须有一个空白字符（S），且允许任意多个空格/制表符/换行；`<!DOCTYPE` 内的各字段之间同样允许任意空白。因此把空白加长到数万字节，得到的文档仍是合法 XML。
- WAF 侧：若它只取文档前 N 字节做解析/正则匹配（XXE 通常写在文档开头，所以"只解析开头"是常见的省事实现），空白把 `<!DOCTYPE ...>` 顶出该窗口，WAF 只看到 `<?xml ...` 前缀，既匹配不到 `<!DOCTYPE`/`<!ENTITY`/`SYSTEM`，也解析不出实体声明。
- 应用侧：完整读到文档，按 XML 规范把 `<?xml S...S version="1.0"?>` 归一化为正常声明，`<!DOCTYPE` 与外部实体照常生效，`&attack;` 被 `file:///etc/passwd` 内容替换。
- 本质是「WAF 检查的字节窗口」与「真实解析器读取的全文」不一致（parser differential 的一种）。

## 触发条件

- 存在把用户可控 XML 交给允许 DOCTYPE / 外部实体的解析器的入口；
- 前置 WAF/过滤器只检查 XML 文档的前缀（固定字节数、首行或第一个 `>` 之前），而不是完整解析整份文档；
- 请求体大小限制允许放入数万字节以上的空白（示例 100500 个空格约 98 KB）；
- 空白只能加在语法允许的位置（`<?xml` 之后、`<!DOCTYPE` 与根名之间、属性之间等），否则应用解析器会报错。

## 利用步骤

1. 用普通 XXE 载荷（`<?xml version="1.0"?><!DOCTYPE msg [<!ENTITY attack SYSTEM "file:///etc/passwd">]><msg>&attack;</msg>`）确认被 WAF 拦截并记录响应。
2. 在 `<?xml` 之后插入一大段空白（长度超过 WAF 检测窗口，例如 100500 个空格），再接 `version="1.0"?>`、原有的 DOCTYPE 与实体引用。
3. 也可把空白插在其他语法允许的位置（`<!DOCTYPE` 与根元素名之间、`<!ENTITY` 各字段之间）。
4. 重新发送同一请求，观察 WAF 是否放行、响应/错误中是否出现文件内容；不放行则继续加长空白或换其他间隙位置。
5. 若 WAF 对请求体大小有限制，可改用其他"合法但无信息量"的填充（注释、属性间空白）占位，或把空白放在更靠近 DOCTYPE 的位置。

## PoC

```xml
<?xml                                                                                             ...（此处约 100500 个空格）...                                                                                                 version="1.0"?>
<!DOCTYPE msg [<!ELEMENT msg ANY><!ENTITY attack SYSTEM "file:///etc/passwd">]>
<msg>&attack;</msg>
```

最小生成示意（空格数量按 WAF 检测窗口调整）：

```bash
python3 - <<'EOF'
pad = ' ' * 100500
xml = '<?xml' + pad + 'version="1.0"?>\n<!DOCTYPE msg [<!ELEMENT msg ANY><!ENTITY attack SYSTEM "file:///etc/passwd">]>\n<msg>&attack;</msg>'
open('payload.xml', 'w').write(xml)
EOF
curl -s -X POST --data-binary @payload.xml -H 'Content-Type: application/xml' http://target/api/xml
```

## 变体与关联

- 变体：把空白插在 `<!DOCTYPE` 与根名之间或 `<!ENTITY` 声明内部；用注释或长属性值填充；对只匹配首个 `>` 之前内容的解析器同样有效。
- 关联：[[web-generic-xxe-utf16be-encoding-filter-bypass]]（同一「WAF/过滤看到的与解析器读到的不同」思路的编码版）、[[web-generic-xxe-waf-external-dtd-unknown-entity-bypass]]（外部 DTD 隐藏实体声明）、[[web-generic-xxe-waf-mixed-encoding-parser-differential-bypass]]（混合编码解析器差异）。
- 边界：WAF 完整解析整份文档、以解析器方式禁用 DOCTYPE/外部实体、或先对文档做规范化再检查时无效；请求体大小上限小于空白长度会被 413 拦掉。

## 检测与防御

- WAF 侧：不要只解析文档前缀，必须对完整文档做规范化后检查；用真正的 XML 解析器并设置 `disallow-doctype-decl`、禁用外部实体；
- 应用侧：初始化解析器时禁用 DOCTYPE、外部通用/参数实体和外部 DTD（最根本的修复）；
- 检测：XML 声明或 DOCTYPE 内出现异常长的空白段（数万字节）；请求体大小异常但结构等价于合法 XML；带 `<!DOCTYPE`/`<!ENTITY`/`SYSTEM` 的请求；
- 限制请求体大小并拒绝明显填充的文档。
