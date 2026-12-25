---
id: web-java-framework-struts2-conversion-error-override-jsp-el-xss
title: Struts2 类型转换失败时 ConversionErrorInterceptor 将原始 String 存入 ValueStack overrides，JSP EL ${id} 经 lookupForOverrides 取值未经 HTML 转义输出导致反射型 XSS（int 强类型属性亦成立）
type: scenario
domain: web
path: web/java/framework/struts2
technique: struts2-conversion-error-override-jsp-el-xss
tags:
- struts2
- xss
- java
- type-conversion
- interceptor
- ognl
- xwork
- valuestack
- jsp-el
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1463
  verified_at: '2026-12-21T08:10:25+08:00'
  notes: 已对照原文全文与5张配图核对：struts-2.5 Demo（ProductAction int id、customizedStack 无 workflow、productInfo.jsp ${id}）、ConversionErrorInterceptor#intercept→ORIGINAL_PROPERTY_OVERRIDE→setExprOverrides、OgnlValueStack.tryFindValue/lookupForOverrides、DefaultWorkflowInterceptor 返回 input 的404与补 input result 复现均与原文一致；原文测试值已替换为abc，无作者名/站点名入卡；原文未提 S2-007 编号/版本区间/CVE，卡内已注明 S2-007 细节来自库内既有卡（非本文内容）；affected_versions 留空正确；dedup 与库内 S2-007 卡为 related（同 overrides 机制但 sink/影响/版本不同），dedup_review 成立。
url: /docs/web/java/framework/struts2/web-java-framework-struts2-conversion-error-override-jsp-el-xss/
draft: false
kb_aliases:
- Struts2 类型转换错误 XSS
- ConversionErrorInterceptor XSS
- overrides 回显 XSS
- ORIGINAL_PROPERTY_OVERRIDE
- lookupForOverrides
- int 属性 XSS
- DefaultWorkflowInterceptor input result
---

# 一句话结论

Struts2 中即使 Action 用 `int id` 这类强类型属性接收参数（按惯性思维更安全），客户端提交非数字字符串触发类型转换错误后，`ConversionErrorInterceptor` 仍会把用户提交的原始 String 经 `getOverrideExpr()` 处理后存入 `fakie`，并在结果渲染前写入 `OgnlValueStack.overrides`；视图里的 JSP EL `${id}` 经值栈 `tryFindValue()` → `lookupForOverrides("id")` 命中 overrides，把原值交给 OGNL 求值后**未经 HTML 转义**直接输出到页面 → 反射型 XSS（原文 Demo 提交 `<svg onload=alert('Oops')>` 弹窗）。该路径能否走通取决于结果名：defaultStack 的 `workflow`（`DefaultWorkflowInterceptor`）在字段错误时把结果改成 `input`，未定义 `input` result 会 404（`No result defined for action ... and result input`）；定义了 `input` result，或自定义拦截器栈里省掉 workflow，则页面渲染、XSS 成立。

# 原理

- **强类型属性与转换错误**：`ParametersInterceptor` 为请求参数寻找 setter；HTTP 参数值是 String，而 Action 只有 `setId(int id)`，提交 `abc` 之类非数字时类型转换失败，进入 `ActionContext.getConversionErrors()`。
- **ConversionErrorInterceptor 保存原值**：`intercept()` 遍历 `conversionErrors`，对每个 `(propertyName, value)`：若 `shouldAddError`，生成转换错误消息并在 Action 为 `ValidationAware` 时 `addFieldError(propertyName, message)`；同时 `fakie.put(propertyName, getOverrideExpr(invocation, value))`。只要 `fakie != null`，就 `stack.getContext().put(ORIGINAL_PROPERTY_OVERRIDE, fakie)` 并注册 `PreResultListener`，在 `beforeResult` 时 `invocation.getStack().setExprOverrides(fakie)`。
- **overrides 进入值栈**：`OgnlValueStack.setExprOverrides(Map)` 把 `fakie` 合并进 `this.overrides`（原文注释：参数值存入 overrides Map）。
- **`${id}` 渲染时的取值**：渲染页面（如 productInfo.jsp）时，JSP EL `${id}` 的解析落到值栈，进入 `OgnlValueStack.tryFindValue(String expr)`：先 `expr = lookupForOverrides(expr)`，其中 `if ((overrides != null) && overrides.containsKey(expr)) expr = (String) overrides.get(expr);`，再 `findValue(expr, defaultType)` / `getValueUsingOgnl(expr)`。也就是说 overrides 命中后，参与 OGNL 求值的不再是属性名 `id`，而是 overrides 中保存的用户原值。原文未展开 Struts 2.5 中 `getOverrideExpr` 的实现，但从现象看（提交 `abc` 页面回显 abc；`id=<svg onload=alert('Oops')>` 渲染出 svg 并弹窗），该原值作为字符串字面量求值后仍还原为原始字符串，随后由 JSP 输出——**这里没有任何 HTML 转义**，于是成为 XSS 向量；哪怕属性声明为 `int`、`getId()` 返回 0，页面输出的也是 overrides 里的原值而不是 `0`。
- **工作流让结果变成 input**：`DefaultWorkflowInterceptor.doIntercept()` 判断 `action instanceof ValidationAware && validationAwareAction.hasErrors()` 时返回 `inputResultName`（默认 `"input"`）。转换错误已通过 `addFieldError` 记了字段错误，于是即便 Action `execute()` 返回 `SUCCESS`，最终 result 名也是 `input`；`struts-default` 的 `defaultStack` 里包含 `workflow` 拦截器。
- **两种配置导致差异**：原文 Demo 用自定义 `customizedStack`（复制 defaultStack 的拦截器清单但**没有** `workflow`）→ 转换错误后仍走 `success` → 直接看到 XSS。若用默认 `defaultStack` 且没有 `<result name="input">` → 404 `No result defined for action xxx and result input`（原文图 04）；补上 `<result name="input">…productInfo.jsp</result>` 后页面又回来了（原文图 05）。原文将其总结为「两种情况可能踩坑」：1）自定义拦截器配置；2）定义了 input `resultName`。作者称曾与官方邮件讨论两个月，结论是由开发者处理。
- **与 S2-007 的区别**（以下 S2-007 细节来自库内既有卡 [[web-java-framework-struts2-s2-007-conversion-error-override-ognl-rce]]，非本文内容）：S2-007（2.0.0–2.2.3）是同一 overrides 机制，但 `getOverrideExpr` 只把值包进单引号不做转义，用户值 `'+(...)+'` 可在 UI 标签回填时闭合引号做 OGNL 表达式注入 → RCE；2.2.3.1 起转义引号后表达式注入被封，但「转换失败原值进 overrides、随视图回显」的设计保留，在现代 2.5 上配合 JSP EL 原样输出即成为反射型 XSS（本卡）。

# 触发条件

- Struts2 应用，Action 属性为 `int`/`Integer` 等强类型，参数绑定可被攻击者控制；
- 拦截器链含 `conversionError`（defaultStack 默认包含）；Action 实现 `ValidationAware`（`ActionSupport` 默认）；
- 展示该属性的视图使用 JSP EL `${id}`（或其它会从值栈取值且不经 HTML 转义的输出）；`<s:property>` 默认会 HTML 转义，不能直接触发；
- 结果渲染可达：使用 defaultStack 时应用需定义 `input` 结果（或自定义栈省掉 `workflow` 拦截器 / 用 `excludeMethods` 排除目标方法），否则 404；
- 原文 Demo 基于 struts-2.5.dtd，文章未给出受影响版本区间（属设计/编码坑，原文未提 CVE）。

# 利用步骤

1. 找到带强类型属性的 Action 参数（如 `id`），提交非数字字符串：
   - 页面回显该字符串 → 已具备 XSS 面；
   - 返回 404 `No result defined for action ... and result input` → 请求被 workflow 拦到 input 但应用未定义 input 结果，可换其他接口或方法再探。
2. 提交 `<svg onload=alert('Oops')>` 验证（原文图 03 弹窗）；如被过滤，可试其他标签/事件或 URL 编码。
3. 自动化时可枚举应用内带 int/Integer 属性绑定的表单与查询接口，逐个以非数字值探测回显与 404。
4. 若应用的错误页（input 结果）指向同一 JSP，同样能在错误分支复现（原文图 05 配置）。

# PoC

```text
# 强类型属性转换失败 → overrides 回显 → 弹窗（原文 Demo）
GET /productInfo?id=%3Csvg%20onload%3Dalert(%27Oops%27)%3E HTTP/1.1
Host: target
```

Action / 配置 / JSP 关键片段：

```java
public class ProductAction extends ActionSupport {
    private int id;
    @Override
    public String execute() {
        Product product = null; // 模拟查询，结果为空
        ServletActionContext.getRequest().setAttribute("target", product);
        return SUCCESS;
    }
    public int getId() { return id; }
    public void setId(int id) { this.id = id; }
}
```

```xml
<action name="productInfo" class="demo.action.ProductAction">
    <result name="success">/WEB-INF/pages/jsp/productInfo.jsp</result>
    <!-- 用 defaultStack 时必须补 input result，否则 404 -->
    <result name="input">/WEB-INF/pages/jsp/productInfo.jsp</result>
</action>
```

```jsp
Sorry, Product with id:<strong> ${id}</strong> not found!
```

```java
// ConversionErrorInterceptor#intercept（节选）
if (shouldAddError(propertyName, value)) {
    String message = XWorkConverter.getConversionErrorMessage(propertyName, stack);
    Object action = invocation.getAction();
    if (action instanceof ValidationAware) {
        ((ValidationAware) action).addFieldError(propertyName, message);
    }
    if (fakie == null) fakie = new HashMap<Object, Object>();
    fakie.put(propertyName, getOverrideExpr(invocation, value));
}
if (fakie != null) {
    stack.getContext().put(ORIGINAL_PROPERTY_OVERRIDE, fakie);
    invocation.addPreResultListener(new PreResultListener() {
        public void beforeResult(ActionInvocation invocation, String resultCode) {
            Map<Object, Object> fakie = (Map<Object, Object>) invocation.getInvocationContext().get(ORIGINAL_PROPERTY_OVERRIDE);
            if (fakie != null) invocation.getStack().setExprOverrides(fakie);
        }
    });
}
```

```java
// OgnlValueStack
private Object tryFindValue(String expr) throws OgnlException {
    Object value;
    expr = lookupForOverrides(expr);
    if (defaultType != null) value = findValue(expr, defaultType);
    else { value = getValueUsingOgnl(expr); if (value == null) value = findInContext(expr); }
    return value;
}
private String lookupForOverrides(String expr) {
    if ((overrides != null) && overrides.containsKey(expr)) {
        expr = (String) overrides.get(expr);
    }
    return expr;
}
```

原文仅验证弹窗（XSS），未做进一步利用。

# 变体与关联

- 同源 overrides 机制但走 UI 标签回填 OGNL 求值 RCE：[[web-java-framework-struts2-s2-007-conversion-error-override-ognl-rce]]（S2-007，Struts 2.0.0–2.2.3）。
- 其他 Struts2 回填/EL 相关：[[web-java-framework-struts2-s2-001-form-repopulate-ognl-rce]]（UIBean 回填 `%{...}` 二次 OGNL）、[[web-java-framework-struts2-s2-002-includeparams-xss]]（`s:url/s:a` includeParams 反射 XSS）。
- 关联行为：`DefaultWorkflowInterceptor` 在任意 ValidationAware 字段错误（不只转换错误）时返回 `input`；应用里「No result defined ... result input」404 往往来自此。input result 指向的页面若渲染未转义输入，同样被用于回显型 XSS。
- 若页面改用 `<s:property>`（默认 escapeHtml）或 `<c:out>` 输出该属性，则本卡 XSS 面不成立；`<s:textfield>` 等 UI 标签回填走 OGNL 求值，属 S2-007 / 2.0–2.2.3 的另一条链。

# 检测与防御

- 检测：强类型参数收到非数字字符串后响应回显位置出现原样字符串；响应含 `No result defined for action ... and result input`；请求参数含 `<svg`、`onload=`、`<script` 等 HTML 特征；JSP 源码中 `${属性名}` 直接输出绑定到强类型属性的变量。
- 防御：视图层对所有 `${...}` 输出做 HTML 转义（`<s:property value="id" escapeHtml="true"/>`、`<c:out>` 或 JSTL `fn:escapeXml`），不要因属性类型是 int 就认为输出安全；避免把转换失败的原值直接回显；校验失败页用统一转义模板；输入白名单校验以缩小回显面。
- 框架方立场：作者与官方讨论两月，官方认为属于开发者使用方式问题（未按框架漏洞修复）。
