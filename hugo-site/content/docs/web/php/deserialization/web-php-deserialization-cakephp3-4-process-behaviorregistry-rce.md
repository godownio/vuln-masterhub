---
id: web-php-deserialization-cakephp3-4-process-behaviorregistry-rce
title: CakePHP 3.x/4.x 反序列化 POP 链：Symfony Process::__destruct → ORM\Table::__call → BehaviorRegistry::call → ServerShell system / CallbackStatement callback
type: scenario
domain: web
path: web/php/deserialization
technique: cakephp3-4-process-behaviorregistry-pop-chain
tags:
- php
- deserialization
- pop-chain
- cakephp
- symfony
- magic-methods
- destruct
- call
- rce
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
affected_versions: CakePHP 3.x ≤3.9.6、4.x ≤4.2.3（原文标记的 Symfony Process 无 __wakeup 限制区间）；__destruct 结构不同的老版本为 3.x ≤3.9.4、4.x ≤4.1.6（原文标记）
verification:
  verified_by: verifier-V890
  verified_at: '2026-11-17T05:18:10+08:00'
  notes: '已对照原文与 32 张图核对：链结构与原文一致——图13 新版 Process::__destruct（create_new_console 判断，否则 stop(0)）/图14 旧版直接 stop(0)，图12 __wakeup throw；图15 stop→isRunning，图16 isRunning 检查 STATUS_STARTED→updateStatus(false)，图17 updateStatus 中 proc_get_status(int 参数只 Warning) 与 readPipes(blocking, close)，图18 readPipes→processPipes->readAndWrite；图19 Table::__call（behaviors->hasMethod→behaviors->call，否则 BadMethodCallException），图20 BehaviorRegistry::call（strtolower+_methodMap[method][0]+has(_loaded)+call_user_func_array([_loaded[behavior],callMethod],args)），图21 hasMethod=isset(_methodMap[strtolower])，图22 has=isset(_loaded)；3.x sink 图23/24 ServerShell::main→system(php -S _host:_port -t documentRoot index.php)，图27 实测 _host=''; id ;'' 命令执行并回显 PHP usage/目录列表；4.x sink 图29 CallbackStatement::fetch（_statement->fetch 后 _callback(row)）、图30 BufferedStatement::fetch（_allFetched/buffer[index]）、图31 BufferedStatement 2019-09-03 修改记录。修正点：卡片原先对 4.x 仅写『未展示清晰回显』，不准确——图32（4.x 效果）显示 proc_get_status Warning、readPipes 处 foreach Warning（说明已进入
    readAndWrite、回传值非数组）后抛出 BadMethodCallException: Unknown method "close" called on Cake\ORM\Table（析构末尾 Process::close() 对 processPipes 调 close()），截图未见清晰命令回显；已按此改写一句话结论/PoC 效果/边界，明确 4.x 需自行调通验证。affected_versions 复核：原文明确给出 3.x ≤3.9.6、4.x ≤4.2.3（无 __wakeup 限制）与老结构 3.x ≤3.9.4、4.x ≤4.1.6，卡中字段与原文一致，未改动。其余：PHP 7.0 与 7.1 参数语义（图01-03 3v4l 实测 Warning/ArgumentCountError）与卡一致；原文明确『poc就不贴了』，卡以对象图代替，合理；confidence medium 恰当。dedup：与 CakePHP5 新链卡（RejectedPromise→ConstTypeNode→Table::__call→BehaviorRegistry→PHPUnit MockClass eval）source/sink 均不同，且该卡版本变体已引用本历史链，非同链；SmtpTransport CVE-2019-11458 入口因 __wakeup 置空 _socket 未打通，skip 合理。CVE 不适用。'
url: /docs/web/php/deserialization/web-php-deserialization-cakephp3-4-process-behaviorregistry-rce/
draft: false
kb_aliases:
- CakePHP 3.x 反序列化
- CakePHP 4.x 反序列化
- Symfony Process __destruct POP
- Cake\ORM\Table __call
- BehaviorRegistry call_user_func_array
- ServerShell main 命令注入
- CallbackStatement fetch callback
---

## 一句话结论

CakePHP 3.x/4.x 项目把 Symfony Process 一起打进 vendor 时，反序列化一个 `Symfony\Component\Process\Process` 对象即可在析构链里走到 `$this->processPipes->readAndWrite()`——只要把 `processPipes` 换成 `Cake\ORM\Table`，`__call('readandWrite')` 会转交 `BehaviorRegistry::call()`，其可控的 `_methodMap`/`_loaded` 属性最终执行 `call_user_func_array([任意对象, 任意公开方法], $args)`；3.x 选 `Shell\ServerShell::main`（其 `system($command)` 可用分号注入，原文实测成功），4.x 按源码推导可改选 `Database\Statement\CallbackStatement::fetch` + `BufferedStatement::fetch` 让可控 callback 以可控数据被调用（原文称此路通，但其 4.x「效果」截图以 `Unknown method "close" called on Cake\ORM\Table` 异常结束、未显示清晰命令回显，仍需自行调通验证）。

## 原理

- **source（Symfony Process）**：旧版 `Process::__destruct()` 在 `options['create_new_console']` 为 false 时执行 `$this->stop(0)`。新版该类新增 `__wakeup()` 直接 `throw BadMethodCallException("Cannot unserialize ...")`，`__wakeup` 先于 `__destruct`，所以只有未加该限制的版本可用（原文：3.x ≤3.9.6、4.x ≤4.2.3）。
- **中间链**：`stop()` → `isRunning()`（要求 `$this->status === STATUS_STARTED`，可控）→ `updateStatus(false)` → `proc_get_status($this->process)`（`$this->process` 可设为数字，只产生 Warning 不终止）→ `readPipes()` → `$this->processPipes->readAndWrite($blocking, $close)`。把 `processPipes` 设为 `Cake\ORM\Table` 对象，该调用即进入 `Table::__call('readandWrite', [bool, bool])`。
- **Table::__call → BehaviorRegistry::call**：`Table::__call` 判断 `$this->behaviors && $this->behaviors->hasMethod($method)` 后执行 `return $this->behaviors->call($method, $args)`。`hasMethod` 把方法名转小写后查 `_methodMap`；`call()` 再检查 `has($_methodMap[$method][0])`（查 `_loaded`），然后 `call_user_func_array([$this->_loaded[$behavior], $callMethod], $args)`。`_methodMap`、`_loaded` 都是可控属性，等于“任意对象 + 任意公开方法 + 受控参数数组”的调用原语。
- **PHP 参数语义**：调用 `ServerShell::main()` 这类无参方法时传多余参数允许（无参函数可以有参调用）；但 PHP ≥7.1 对有参函数缺参直接 `ArgumentCountError`，所以 sink 要选无参或参数可容忍的方法。
- **3.x sink**：`Cake\Shell\ServerShell::main()` 无参，拼接 `php -S %s:%d -t %s` 后 `system($command)`；`_host` 可控，设成 `; id ;` 即可多语句执行（Linux 分号，Windows `&`）。
- **4.x sink**：ServerShell 被移除/改名 `ServerCommand`，改用 `Cake\Database\Statement\CallbackStatement::fetch($type)`：先 `$row = $this->_statement->fetch($type)`，再 `return $row === false ? $row : $callback($row)`。把 `_callback` 设为 `system` 等可调用名、`_statement` 设为 `BufferedStatement`（其 `fetch` 从可控 `buffer[$index]` 返回攻击者字符串），`$row` 即被当作命令执行；`fetch` 的 `$type` 参数正是 `readAndWrite` 传来的 bool。
- **为什么成立**：所有跳板属性（`processPipes`、`status`、`process`、`_behaviors`、`_methodMap`、`_loaded`、`_callback`、`_statement`、`buffer`）都可经反序列化任意赋值，链路中唯一的“安全判断”都是对象属性比较，没有类型/白名单约束。

## 触发条件

- 应用存在可控 `unserialize()` 入口（请求参数、缓存、队列、session 等），且未使用 `allowed_classes` 白名单。
- 项目兼容 CakePHP 3.x ≤3.9.6 或 4.x ≤4.2.3，vendor 中同时存在 `symfony/process` 对应旧版本与 CakePHP ORM/Shell/Database 类。
- 3.x 需要 `Cake\Shell\ServerShell` 存在；4.x 需要 `Cake\Database\Statement\CallbackStatement`/`BufferedStatement` 存在（原文称 2019-09-03 之后的版本均可，3.x 某些版本也适用）。
- 目标版本 `Process` 没有 `__wakeup` 抛异常限制（原文给出的版本上限）。

## 利用步骤

1. 确认入口可控与依赖版本：CakePHP 3.x/4.x、vendor 内 Symfony Process 版本的 `__destruct/__wakeup` 形态。
2. 构造 Process 对象：`options['create_new_console']=false`（进入 else 分支 `stop(0)`）、`status=STATUS_STARTED`、`process` 设为任意数字、`processPipes` 设为 `Cake\ORM\Table`。
3. 构造 Table：`_behaviors` 为 `Cake\ORM\BehaviorRegistry`；设置 `_methodMap['readandwrite'] = [行为键, 目标方法]`、`_loaded[行为键] = 目标对象实例`（3.x 为 ServerShell，4.x 为 CallbackStatement）。
4. 3.x：ServerShell 的 `_host` 设为 `; 命令 ;`（`_port`/`_documentRoot` 任意），析构时 `main()` 的 `system` 执行命令。
5. 4.x：CallbackStatement 的 `_callback` 设为 `system`，`_statement` 设为 BufferedStatement（`buffer=['命令']`、`index=0`、`_allFetched=true`），使 `fetch` 返回命令字符串后被 `$callback($row)` 执行。
6. `serialize` 后提交到入口，观察命令执行/回显。

## PoC

原文明确「poc就不贴了」，未提供完整序列化字符串。对象图（属性名按对应版本源码）：

```text
Symfony\Component\Process\Process:
  options.create_new_console = false
  status = Process::STATUS_STARTED
  process = 1
  processPipes = Cake\ORM\Table:
    _behaviors = Cake\ORM\BehaviorRegistry:
      _methodMap = { "readandwrite": ["x", "main"] }        # 4.x: ["x", "fetch"]
      _loaded    = { "x": Cake\Shell\ServerShell }          # 4.x: CallbackStatement
Cake\Shell\ServerShell:
  _host = "; id ;"     # 3.x 命令注入
# 4.x 另需:
CallbackStatement:
  _callback = "system"
  _statement = BufferedStatement:
    _allFetched = true
    buffer = ["id"]
    index = 0
```

命令注入效果（原文截图，3.x 已打通）：`php -S ; id ;:0 -t "" "/index.php"` 被 `system` 执行，页面返回 PHP usage 与目录列表。4.x 原文称同思路可通杀 2019-09-03 之后的版本；其「效果」截图（图32）显示 `proc_get_status() expects parameter 1 to be resource, int given` 与 readPipes 处 `Invalid argument supplied for foreach()` 的 Warning 后，抛出 `BadMethodCallException: Unknown method "close" called on Cake\ORM\Table`——说明链路已进入 readPipes/readAndWrite（回传值非数组导致 foreach 警告），随后析构流程中 `Process::close()` 又对 `processPipes` 调 `close()` 而异常；截图未见清晰命令回显，4.x sink 是否真正执行命令需自行调通确认。

变体：`_methodMap` 键必须小写（`strtolower($method)`）；`hasMethod`/`has` 均为 `isset` 判断，因此对应键值必须存在；`__destruct` 分支随版本变化（老版本直接 `stop(0)`，新版本先判断 `create_new_console`，故统一设 false 进入 else）。

## 变体与关联

- 同框架新版链：CakePHP 5.x 的 `RejectedPromise::__destruct → ConstTypeNode::__toString → Table::__call → BehaviorRegistry::call → PHPUnit MockClass::generate eval`，见 [[web-php-deserialization-cakephp5-rejectedpromise-behaviorregistry-mockclass-eval]]；本卡是该卡“版本变体”中提到的 3.x/4.x 历史链的具体展开。
- 另一个入口：`SmtpTransport::__destruct → disconnect`（CVE-2019-11458，3.7.7 修复），但新版 `__wakeup` 把 `_socket` 置空导致异常，不可用；原文因此选择 Process。
- 关联：[[web-php-deserialization-call-variable-class-method-reflection-invokeargs]]（`__call` + 变量类/方法调用原语）、[[web-php-deserialization-destruct-system-webshell-base64]]（析构直连命令执行）。
- 边界：新版 CakePHP/Symfony 的 `__wakeup` 限制会让整链在 source 处失败；未安装 ServerShell（4.x 已移除）需换 4.x sink；sink 方法需要能在参数个数不匹配时正常执行；原文 4.x 变体未见清晰回显（图32 以 `Unknown method "close" called on Cake\ORM\Table` 异常结束），落地前需自行调通。

## 检测与防御

- 不要对不可信输入调用 `unserialize()`，改用 JSON；必须反序列化时用 `allowed_classes` 白名单并做 HMAC 签名校验。
- 升级 CakePHP 与 symfony/process 到含 `__wakeup` 抛异常/修复的版本；生产环境 `--no-dev` 精简 vendor，减少 gadget 面。
- 代码审计：关注 `__destruct` 中对可控对象的方法调用、`ObjectRegistry::_methodMap/_loaded` 动态分发、`call_user_func_array` 的可控类/方法、`system/exec` 在框架 Shell 类中的可达性。
- 检测：请求体出现 `O:` 序列化串且类名含 `Symfony\\Component\\Process\\Process`、`Cake\\ORM\\Table`、`BehaviorRegistry`、`CallbackStatement`、`ServerShell`；反序列化后进程出现异常 `proc_get_status` Warning 与 `call_user_func_array` 堆栈。
