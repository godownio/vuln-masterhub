---
id: web-java-expression-ognl-mybatis-provider-concat-ognl-injection
title: MyBatis Provider 动态 SQL 先拼接后解析：用户输入进入 SQL 模板触发 ${} OGNL 表达式注入 RCE
type: scenario
domain: web
path: web/java/expression/ognl
technique: mybatis-provider-concat-ognl-injection
tags:
- java
- mybatis
- ognl
- expression-injection
- provider
- sql
- rce
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T14:59:26+08:00'
  notes: 已对照原文全文及9张图核对：${} 经 GenericTokenParser 截出后由 BindingTokenParser.handleToken->OgnlCache.getValue 求值（图04/05/09）、普通参数先解析模板后插入不二次求值（图06/07）、Provider 先拼接后解析可触发（原文 EmployeeSqlProvider 与图09）均与卡片一致；未设 affected_versions 符合原文（图03 的 mybatis-3.4.5 仅为测试环境）。与 web-generic-sqli-mybatis-dollar-brace-injection 为 ${} SQL注入视角与本卡 OGNL 求值视角，非同链，保留。
url: /docs/web/java/expression/ognl/web-java-expression-ognl-mybatis-provider-concat-ognl-injection/
draft: false
kb_aliases:
- MyBatis OGNL 注入
- SelectProvider OGNL 注入
- ProviderSqlSource 表达式注入
- TextSqlNode OgnlCache 求值
- MyBatis ${} 命令执行
- mybatis ognl expression injection
---

## 一句话结论

MyBatis 对 SQL 模板中的 `${}` 不是纯文本替换，而是把 `${}` 内的内容交给 `OgnlCache.getValue()` 按 OGNL 表达式求值；普通用法里参数值是在模板解析完之后才插入、不会二次求值，因此往参数值里塞 `${...}` 不生效——但当 Mapper 使用 `@SelectProvider`/`@UpdateProvider` 等 Provider 注解、Provider 方法用字符串拼接把用户输入放进返回的 SQL 字符串时，用户输入先成为 SQL 模板的一部分、随后才被 MyBatis 解析，注入 `${@java.lang.Runtime@getRuntime().exec(...)}` 即可触发 OGNL 表达式注入并直接命令执行。

## 原理

- **`${}` 是 OGNL 求值入口**：MyBatis 的 `DynamicSqlSource.getBoundSql()` 通过 `SqlNode.apply()` 逐节点处理 SQL 文本；`TextSqlNode.apply()` 用 `GenericTokenParser("${", "}")` 截出表达式，交给 `BindingTokenParser.handleToken()`，后者先准备 bindings（`_parameter`、`value` 等），再调用 `OgnlCache.getValue(content, context.getBindings())`，把结果 `String.valueOf` 后拼回 SQL。因此写在模板里的 `${@java.lang.Runtime@getRuntime().exec("calc")}` 会被当作 OGNL 静态方法表达式直接执行。
- **普通参数为什么不能直接注入 OGNL**：XML 中写 `${lastName}` 时，被解析的文本是 XML 模板本身，`${lastName}` 的内容 `lastName` 被 OGNL 求值为参数对象的属性值，再把该值作为字符串拼进 SQL。攻击者放在 `lastName` 参数值里的 `${...}` 只是"插入的数据"，不会再经过 `TextSqlNode`/`GenericTokenParser`，所以不会被执行——即"先解析模板、后放入参数值"。
- **Provider 改变了顺序**：`ProviderSqlSource` 先反射调用 Provider 方法拿到 SQL 字符串（方法参数即用户输入），然后把返回的字符串交给 LanguageDriver 的 `createSqlSource()` 重新构建 SqlSource；如果 Provider 内部用 `"lastName = '" + lastName + "'"` 之类方式拼接用户输入，最终 SQL 文本里就包含了攻击者的 `${...}`，随后 `TextSqlNode` 解析它并交给 OGNL 求值——"先拼接、后解析模板"，文本注入因此升级为表达式注入。
- **危害升级的原因**：普通 `${}` 注入只能改写 SQL 语法；OGNL 求值发生在 SQL 执行之前，可以直接调用 `Runtime`/`ProcessBuilder`、加载任意类，表达式执行完即使最终 SQL 报错，命令也已执行。
- **注解 `@Select("... ${x}")` 与 XML 等价**：它们都在模板文本阶段解析、参数值后插入，同样不能靠参数值注入 OGNL；只有让用户输入进入"将被解析的 SQL 文本"（Provider 拼接、或程序动态拼 SQL 后再走 `${}` 模板）才成立。

## 触发条件

- 应用使用 MyBatis 3.x，Mapper 使用 Provider 系列注解（`@SelectProvider`、`@InsertProvider`、`@UpdateProvider`、`@DeleteProvider`）或等价地经 `ProviderSqlSource` 生成 SQL。
- Provider 方法把用户可控字符串拼接进返回的 SQL 文本，而不是用 `#{}` 绑定参数。
- 用户输入未被白名单/正则截断（需要能带入 `${`、`}` 字符）。
- 目标环境允许 OGNL 访问静态方法/构造对象（MyBatis 自带的 OGNL 求值无 Struts2 那套安全成员访问限制，`@java.lang.Runtime@getRuntime()` 通常可用；受限时可用反射写法绕过）。

## 利用步骤

1. 代码审计：搜索 `@SelectProvider` 等注解及对应 Provider 类，检查方法内是否有字符串拼接把参数写进 SQL（`new SQL(){{ WHERE("... '" + param + "'"); }}`、`return "select ... where x='" + param + "'"` 等）。
2. 确认参数进入的是 Provider 返回的 SQL 文本，而不是 XML/注解中的 `#{}` 占位符。
3. 在可控参数里放入 OGNL 表达式，例如 `${@java.lang.Runtime@getRuntime().exec("calc")}`；SQL 原有引号包裹不影响 `${}` 被 `GenericTokenParser` 截出求值。
4. 观察副作用（弹计算器/写文件/外带请求）确认执行；最终 SQL 可能因表达式返回值不合法而报错，属正常现象。
5. 需要回显或复杂载荷时，参考同目录 OGNL 绕过与出网卡片组合使用。

## PoC

不安全的 Provider 写法：

```java
public class EmployeeSqlProvider {
    public String getUserByLastName(final String lastName) {
        return new SQL() {{
            SELECT("*");
            FROM("employee");
            WHERE("lastName = '" + lastName + "'");   // 用户输入被拼接进 SQL 文本
        }}.toString();
    }
}
```

Mapper 与触发：

```java
@SelectProvider(type = EmployeeSqlProvider.class, method = "getUserByLastName")
List<Employee> getUserByname(String lastName);

// 传入参数（GET/POST/JSON 字段均可）
lastName = ${@java.lang.Runtime@getRuntime().exec("calc")}
```

对照：普通模板参数不会执行——`<select ...>... where lastName like ${lastName}</select>` 中把 `${@java.lang.Runtime@getRuntime().exec("calc")}` 作为 `lastName` 参数值传入不会弹计算器，因为模板解析先于参数插入。

## 变体与关联

- **变体（反射绕过 OGNL 限制）**：若表达式中直接调用 `Runtime` 被拦截，可用 `@java.lang.Class@forName(...)` + `Method.invoke` 反射调用，见 [[web-java-expression-ognl-high-version-reflection-invoke-bypass]]；需要更强能力时可结合 [[web-java-expression-ognl-jshell-eval-bypass]]、[[web-java-expression-ognl-classpathxmlapplicationcontext-remote-xml-rce]]。
- **变体（表达式长度/字符限制）**：MyBatis 内嵌 OGNL 默认无 Struts2 的 expressionMaxLength 限制；若其他入口有限制参考 [[web-java-expression-ognl-expression-maxlength-apply-bypass]]。
- **同落点的 SQL 注入视角**：[[web-generic-sqli-mybatis-dollar-brace-injection]] 描述 `${}` 的五类拼接点与 SQL 注入利用；本卡补的是"何时 `${}` 内容本身可被攻击者控制并被 OGNL 求值"这一升级条件。
- **同类顺序问题**：任何"先用 ${} 模板解析、再把用户输入拼进去"的框架/自研 SQL 组装逻辑都可能出现，审计时以"解析与拼接的先后顺序"判断。

## 检测与防御

- 防御：Provider 方法一律用 `#{}` 绑定或 `SqlBuilder` 参数化，禁止字符串拼接用户输入；无法参数化的标识符位置使用固定枚举/白名单；Controller 层对进入 SQL 文本的字段做字符白名单（拒绝 `${`、`}`、`@`）。
- 代码审计：搜索 Provider 注解与 `${}`；追踪用户输入是否在 SQL 文本解析前被拼接；关注 `new SQL(){{...}}`、字符串加号拼接、`String.format` 构造 SQL 的 Provider。
- 运行检测：开启 MyBatis SQL 日志，若最终 SQL 中出现用户输入里的 `${`、`@`、`exec` 等表达式特征则告警；RASP 监控 `OgnlCache.getValue`/OGNL AST 求值与紧随其后的 `Runtime.exec`/`ProcessBuilder` 调用。
