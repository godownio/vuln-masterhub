---
id: web-php-rce-namespace-sha1-shadow-reflection-private-gethash-bypass
title: PHP 命名空间同名函数遮蔽内置 sha1 + 反射调用私有 getHash：在 interesting 命名空间定义 sha1() 接管 SDK 校验，让 sha1($key) === $this->getHash() 恒真绕过 key 验证
type: scenario
domain: web
path: web/php/rce
technique: php-namespace-sha1-shadow-reflection-private-gethash-bypass
tags:
- php
- reflection
- namespace
- function-shadow
- sha1
- verification-bypass
- private-method
- code-execution
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1332
  verified_at: '2026-12-16T20:57:53+08:00'
  notes: 已对照原文全文与图13/14核对：index.php include "{$lfi}.php"（$lfi=$_GET["route"]）、app/flag.php 的 FlagSDK 实例化与 verify($key)/Wrong Key 流程、Up10aD.php 按 MIME 定后缀（gif/jpg）存 upload/、sdk开发文档 verify() 的 sha1($key)===$this->getHash() 与示例 return 值、命名空间注入 + ReflectionClass("interesting\FlagSDK")->getMethod("getHash")->setAccessible(true)->invoke 的 PoC 均与原文/图一致；注入块内使用 \ReflectionClass 全局限定正确。原文未声明组件版本，affected_versions 留空正确。未在本机复跑。
url: /docs/web/php/rce/web-php-rce-namespace-sha1-shadow-reflection-private-gethash-bypass/
draft: false
kb_aliases:
- 命名空间覆盖 sha1
- 同名函数遮蔽内置函数
- interesting\sha1
- ReflectionClass getMethod setAccessible invoke 私有方法
- 反射调 getHash
- PHP 校验绕过 反射
---

## 一句话结论

PHP 命名空间内未限定的函数调用（如 `interesting\FlagSDK::verify()` 中的 `sha1($key)`）会优先解析到当前命名空间下的同名函数 `interesting\sha1`，存在时完全遮蔽内置 `sha1`。在获得文件写/代码执行后，向 `app/flag.php` 顶部插入 `namespace interesting; function sha1($var){...}`，函数体内用 Reflection 取 `FlagSDK` 的私有/保护方法 `getHash`（`getMethod('getHash')->setAccessible(true)->invoke($instance)`）并返回其值，即可让 `sha1($key) === $this->getHash()` 恒成立，`verify($key)` 返回真值（flag），无需知道或爆破任何 key。

## 原理

- **校验逻辑**（备份文档/`app/flag.php`，图 12、13）：
  ```php
  public function verify($key) {
      if (sha1($key) === $this->getHash()) {
          return "too{young-too-simple}";   // 文档示例占位，与真 flag 无关
      }
      return false;
  }
  ```
  `app/flag.php`：`use interesting\FlagSDK; $sdk = new FlagSDK(); $key = $_GET['key'] ?? false; if (!$key) {...exit();} $flag = $sdk->verify($key); if ($flag) echo $flag; else echo "Wrong Key";`。文档特别注明“此处调用的 sha1 函数为 PHP 语言内建的 hash 函数”，提示点不是碰撞而是调用解析。
- **PHP 命名空间函数解析顺序**：在命名空间 `interesting` 内调用未加 `\` 限定的 `sha1($key)`，PHP 先查 `interesting\sha1`，不存在才回退到全局内置 `sha1`。向被包含执行的 `app/flag.php` 顶部注入 `namespace interesting; function sha1($var) {...}` 后，SDK 代码里的 `sha1()` 就落到攻击者函数上。注入文件本身处在全局命名空间，注入块内需写 `namespace interesting;`，开头的类引用写成 `\ReflectionClass` 等全局限定名。
- **反射调私有/保护方法**：`$class = new \ReflectionClass('interesting\FlagSDK'); $method = $class->getMethod('getHash'); $method->setAccessible(true); $instance = $class->newInstance(); return $method->invoke($instance);`——Reflection 绕过 private/protected 可见性调用 `getHash()`，把 SDK 计算出的目标哈希（或解密结果）直接作为 `sha1($var)` 的返回值；`verify()` 中的严格比较恒成立，于是返回 SDK 的真实结果。
- **前提衔接**：先利用 `index.php` 的 `include "{$lfi}.php"`（`$lfi = $_GET['route']`）包含 `app/Up10aD.php` 打开上传（仅 gif/jpg，按 MIME 定扩展名，存到 `upload/`），再用 `zip://`/`phar://` 包含上传压缩包里的脚本 getshell；拿到代码执行/文件写后向 `app/flag.php` 开头添加代码，访问时 `key` 随便填。
- 原文提到文档里的 `return "too{young-too-simple}"` 只是例子，真实语句类似 `openssl_decrypt(file_get_contents(flag 路径), '加密算法', $key)`（即 getHash/返回值的真实内容与加密 flag 文件相关）。

## 触发条件

- PHP 应用/库在命名空间内未加全局限定地调用内置函数（如 `sha1()`），并与对象私有/保护方法的结果做严格比较。
- 攻击者已具备写 PHP 文件或代码执行能力（如上传 + 文件包含组合），且被修改文件会定义目标类所在命名空间（`interesting`）下的同名函数。
- 目标方法为 private/protected，可被 `ReflectionMethod::setAccessible(true)` 后 `invoke`（PHP 8.1+ 私有方法反射本身即可调用；低版本需 setAccessible）。
- 不是 `disable_functions` 禁用 Reflection 类的环境（未禁用 `ReflectionClass`/`ReflectionMethod`）。

## 利用步骤

1. 读备份/`sdk开发文档.txt` 与 `app/flag.php`，确认 `verify()` 依赖 `sha1($key) === $this->getHash()`、命名空间 `interesting\FlagSDK` 以及 `hash` 函数提示。
2. 经前段 LFI + 上传（`app/Up10aD.php`）+ `zip://`/`phar://` 取得文件写/webshell。
3. 在 `app/flag.php` 开头插入 `namespace interesting; function sha1($var){ ...反射调 getHash... }`。
4. 访问 `?route=app/flag&key=任意值`。
5. `app/flag.php` 调 `$sdk->verify($key)` → `sha1($key)` 解析到注入函数 → 返回真实 `getHash()` → 比较恒真 → 回显 flag。

## PoC

```php
namespace interesting;
function sha1($var) {
    $class = new \ReflectionClass('interesting\FlagSDK');
    $method = $class->getMethod('getHash');
    $method->setAccessible(true);
    $instance = $class->newInstance();
    return $method->invoke($instance);
}
```

（插入 `app/flag.php` 顶部；参数 `$var` 仅占位未使用。原文表述 getHash 为“私有、保护方法”，具体可见性按目标源码确认。）

## 变体与关联

- 同一命名空间遮蔽思路适用于任何未限定调用的内置函数（`md5`、`file_get_contents`、`strcmp` 等）：凡校验依赖“内置函数结果”，都可考虑 `namespace X; function 内置名(){...}` 接管。
- 反射调私有/保护方法、任意函数调用的其他卡：`web-php-rce-variable-class-function-call-reflection`、`web-php-deserialization-reflection-private-property-payload`、`web-php-rce-class-exists-new-classname-builtin-instantiation`。
- 前段 LFI 强制 `.php` 后缀 + 上传压缩包 getshell 的通用手法见 `web-php-file-inclusion-zip-wrapper-forced-suffix`（本卡不重复展开）。

## 检测与防御

- 校验代码用全局限定 `\sha1()` 或 `hash('sha1', ...)`/`hash_hmac` 等，并避免把“私有方法 + 内置函数”当作安全边界；反射可绕过可见性。
- 代码审计/运行时监控：命名空间中出现与内置函数同名的函数定义（`namespace xxx; function sha1(...)`）是可疑特征；对应用文件做完整性校验/告警。
- 上游修复：封堵上传 + 文件包含链；运行环境禁用不必要的 Reflection 能力并限制文件写权限。
