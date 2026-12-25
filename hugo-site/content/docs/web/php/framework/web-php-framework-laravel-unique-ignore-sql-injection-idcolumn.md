---
id: web-php-framework-laravel-unique-ignore-sql-injection-idcolumn
title: Laravel 5.8 Rule::unique()->ignore() SQL 注入：ignore 值闭合 unique 规则串引号、CSV 拆字段后把可控列名（idColumn）带入 PDO WHERE 报 Unknown column
type: scenario
domain: web
path: web/php/framework
technique: laravel-unique-ignore-rule-string-csv-idcolumn-injection
tags:
- web
- php
- laravel
- framework
- sqli
- validation
- rule-unique
- pdo
- identifier-injection
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
affected_versions: Laravel 5.8（原文标题标注，未给修复版本区间）
verification:
  verified_by: V1312
  verified_at: '2026-12-15T22:20:21+08:00'
  notes: '已对照原文与 11 张截图逐一核对：01 users 表数据；02/03 ?username=1&id=1 false 与 ?username=admin&id=2 true 对照；04 控制器 Validator::make + Rule::unique("users")->ignore($request->input("id")) 断点代码；05 ignore($id,$idColumn=null) 赋 $this->ignore=$id、$this->idColumn=$idColumn??''id''；06 未修复 __toString sprintf(''unique:%s,%s,%s,%s,%s'') 裸拼 ignore 引号；07 修复版第69行 addslashes($this->ignore)；08 正常 SQL where `username` = ? and `id` = ?；09 注入请求 id=1","liusha","；10 Watch wheres 为 where `username` = ? and `liusha` <> ? and `` = ?；11 报错 SQLSTATE[42S22] Column not found: 1054 Unknown column ''liusha'' in ''where clause''，均与卡片一致。版本：原文标题明确写 Laravel 5.8，按 KB 惯例用 set-versions 设为 Laravel 5.8（原文标题标注，未给修复版本区间）；无 CVE 编号（原文未给，未猜）。dedup 排除自身后候选全为 new，无 related/likely_duplicate，dedup_review 成立。边界如实：原文仅演示到 Unknown column 报错（可控列名进入 WHERE），未演示数据提取，confidence 记 medium 合理。无 sources 字段；路径 web/php/framework 合法、domain=web=首段；标题/别名/正文无比赛名。'
url: /docs/web/php/framework/web-php-framework-laravel-unique-ignore-sql-injection-idcolumn/
draft: false
kb_aliases:
- Laravel 5.8 SQL 注入
- Rule unique ignore 注入
- ignore 函数 SQL 注入
- idColumn 列名注入
- Laravel 唯一性验证注入
- unique 规则串引号闭合
---

## 一句话结论

Laravel 5.8 的 `Rule::unique()` 在调用 `->ignore($id, $idColumn)` 时，`Unique::__toString()` 把 ignore 值用一对双引号直接拼进 `unique:table,column,"ignore",idColumn,wheres` 规则串（修复前无转义）；当 ignore 值来自请求且含 `"` 时，攻击者可闭合引号，借规则解析按逗号拆字段把可控列名挤成 `idColumn`/额外 where 条件，最终作为**列名**进入 PDO 查询：原文传 `id=1","liusha","` 后 SQL 变为 `... where \`username\` = ? and \`liusha\` <> ? and \`\` = ?`，MySQL 报 `Unknown column 'liusha' in 'where clause'`。

## 原理

- **验证规则**：控制器里 `Validator::make($request->input(), ['username' => ['required', Rule::unique("users")->ignore($request->input("id"), $request->input("column"))]])`（原文测试环境写法，两参；常见写法是单参 `->ignore($request->input("id"))`，不传第二参时 idColumn 默认 `id`）。
- **状态赋值**：`ignore($id, $idColumn = null)` 内部就是 `$this->ignore = $id; $this->idColumn = $idColumn ?? 'id'; return $this;`——`$idColumn` 不校验、不白名单。
- **规则字符串化**：`Unique::__toString()` 用 `sprintf('unique:%s,%s,%s,%s,%s', $this->table, $this->column, $this->ignore ? '"'.$this->ignore.'"' : 'NULL', $this->idColumn, $this->formatWheres())` 再 `rtrim(..., ',')`。未修复版本 ignore 段是裸拼 `'"'.$this->ignore.'"'`；原文截图的修复版改成 `'"'.addslashes($this->ignore).'"'`（Laravel 社区认为 addslashes 不是根本方案，ignore 的某些写法仍可能出问题）。
- **逗号拆字段**：Laravel 把 `unique:` 后的规则串按 CSV 方式拆分参数（`str_getcsv`，支持引号包裹）。ignore 值里的 `"` 可闭合那段引号，使其后的逗号变成新的字段分隔符，攻击者从而控制 `parameters[2]`（id）、`parameters[3]`（idColumn）和 `parameters[4..]`（额外 where 条件）。
- **列名进 SQL**：这些参数被验证器与 `DatabasePresenceVerifier` 直接当列名使用——`where($column, '=', $value)`、`where($idColumn, '<>', $excludeId)`、`addWhere($query, $key, $extraValue)`（键值对为「列名=>绑定值」）。值走 PDO 参数绑定（键值注入无效），而列名只被 Query Builder 用反引号包裹、无白名单，攻击者因此控制了 WHERE 里的标识符。
- **原文 payload 推演**：`id=1","liusha","` 拼进 `'"'.$this->ignore.'"'` 后成为 `"1","liusha",""`，接默认 idColumn `id` 得规则串 `unique:users,username,"1","liusha","",id`；CSV 拆出 `users / username / 1 / liusha / 空 / id` → 生成 `where \`username\` = bbb and \`liusha\` <> 1 and \`\` = 'id'`，MySQL 报 1054 Unknown column 'liusha'。
- **为什么成立**：PDO 预编译保护的是「值」；此缺陷把用户输入带到了「列名/标识符」位置，且规则串拼接层对引号不转义、解析层又把逗号当分隔，两层叠加造成参数错位。

## 触发条件

- 应用使用 Laravel `Rule::unique(...)->ignore(...)`，且把用户可控输入传入 ignore 的 `$id`（或直接传可控的 `$idColumn`）。
- Laravel 版本未包含 addslashes 修复（原文针对 5.8）。
- 用户输入中的 `"` 与 `,` 未被过滤/转义，能进入规则串。
- 后端为 PDO 预编译：注入位在列名而非值。

## 利用步骤

1. 审计控制器：找 `Rule::unique(` 的 `ignore(` 实参是否来自 `$request->input(...)` 等用户输入；确认是单参还是两参写法。
2. 断点/调试观察正常请求生成的 SQL，确认形态为 `select count(*) as aggregate from \`users\` where \`username\` = ? and \`id\` = ?`。
3. 构造 id 值 `1","liusha","`：闭合 ignore 外层引号并在后面塞逗号字段，让解析出的 idColumn 变成 `liusha`。
4. 请求 `?username=bbb&id=1","liusha","`，页面出现 `SQLSTATE[42S22]: Column not found: 1054 Unknown column 'liusha' in 'where clause'`，证明可控列名进入了 WHERE。
5. 调整引号/逗号字段布局即可指定任意列名/额外 where 条件（原文止步于报错演示）。

## PoC

```php
// 漏洞触发点（Laravel 5.8 控制器；原文测试环境为两参形式，此处为常见单参写法）
Route::any("index", function (Request $request) {
    $validator = Validator::make($request->input(), [
        'username' => [
            'required',
            Rule::unique("users")->ignore($request->input("id")),
        ],
    ]);
    dump($validator->fails());
});
```

```http
GET /index?username=bbb&id=1","liusha"," HTTP/1.1
Host: www.z.com
```

未修复时生成的 SQL：`select count(*) as aggregate from \`users\` where \`username\` = bbb and \`liusha\` <> 1 and \`\` = id`；页面报错 `SQLSTATE[42S22]: Column not found: 1054 Unknown column 'liusha' in 'where clause'`。

原文截图中的修复代码（`__toString()` 第 69 行）：`$this->ignore ? '"'.addslashes($this->ignore).'"' : 'NULL'`。

## 变体与关联

- **两参写法更直接**：`->ignore($request->input("id"), $request->input("column"))` 时 `$idColumn` 完全来自 `column` 参数，无需引号闭合即可指定任意列名（原文测试环境初版即此形态，后改单参跟踪）。
- 关联：[[web-php-framework-joomla-com-fields-fullordering-unauth-sqli]]（同为框架把用户输入送入标识符位置——ORDER BY 列名 / WHERE 列名类注入）。
- 关联：[[web-php-framework-laravel-cve-2018-15133-appkey-cookie-xsrf-unserialize-rce]]（同一组件生态的其他 Laravel 漏洞卡）。
- 边界：原文仅演示到 `Unknown column` 报错（可控列名进入 WHERE），未演示数据提取或完整 SQLi 链；列名会被 Query Builder 反引号包裹，能否突破反引号取决于该版本是否转义内嵌反引号（原文未验证）。修复版 addslashes 仍有社区争议。

## 检测与防御

- 修复：升级到含 `addslashes($this->ignore)` 修复的版本；代码层不要把用户输入直接传给 `ignore()`——先用 `(int)` 强转或用 `auth()->id()` 等可信值，`$idColumn` 固定常量并白名单校验。
- 审计信号：`Rule::unique(...)->ignore($request->...)`、`Validator::make($request->input()` 全量输入直传、idColumn 来自请求。
- 检测：验证接口请求参数含 `",` 序列或引号逗号混排；异常日志出现 `Unknown column` 且列名非常规/非业务字段，伴随同参数高频枚举请求。
