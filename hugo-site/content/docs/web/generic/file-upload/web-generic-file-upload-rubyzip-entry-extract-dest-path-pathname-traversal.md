---
id: web-generic-file-upload-rubyzip-entry-extract-dest-path-pathname-traversal
title: Rubyzip 路径遍历：Entry#extract 传入 dest_path 时跳过 name_safe? 校验，且 `Pathname#+` 把 `../` 规范化掉 → 任意文件写入（Rails 写 config/initializers/*.rb 重启后 RCE）
type: scenario
domain: web
path: web/generic/file-upload
technique: rubyzip-entry-extract-dest-path-pathname-traversal
tags:
- ruby
- rubyzip
- zip-slip
- path-traversal
- arbitrary-write
- rails
- initializers
- code-audit
cve: []
severity: high
confidence: high
status: verified
affected_versions: Rubyzip v1.2.2 以前
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1326
  verified_at: '2026-12-16T17:17:51+08:00'
  notes: 已对照原文与唯一图片 img/01.png 核对：Entry#extract(dest_path=nil) 只在 dest_path.nil? 时检查 name_safe?、name_safe? 源码、Pathname#+ 把 ../ 规范化为 /path/traversal（IRB 输出）、evilarc absolutepath.zip 写出 /tmp/file.txt、Rails config/initializers 启动加载且需重启（DoS+全路径泄露）、用法表格四行均与原文/图一致；affected_versions 按原文（Rubyzip v1.2.2 以前）保留，无 CVE；dedup 除自身外均为 new；未执行 PoC。
url: /docs/web/generic/file-upload/web-generic-file-upload-rubyzip-entry-extract-dest-path-pathname-traversal/
draft: false
kb_aliases:
- Rubyzip 路径遍历
- rubyzip zip slip
- Entry#extract dest_path 绕过
- Pathname 加法 路径穿越
- name_safe 绕过
- Rails initializers 写文件 RCE
- 破坏性 zip 解压 Ruby
---

## 一句话结论

Rubyzip（v1.2.2 及其此前版本）的 `Entry#extract(dest_path = nil)` 只在 `dest_path.nil?` 时才调用 `name_safe?` 校验——调用方一旦传入目标路径，库完全不做校验（注释明说「调用者负责确保 dest_path 安全」）；而 Web 应用常写成 `entry.extract(parent_directory + entry.name)`，其中 `parent_directory` 是 `Pathname` 对象，`Pathname#+` 会把 `../` 规范化掉（`Pathname.new("/tmp/random_uuid/") + "../../path/traversal"` → `/path/traversal`）。两个特性叠加：上传含 `../` 或绝对路径条目名的 zip 就能把文件写到任意可写位置；在 Rails 中写到 `/config/initializers/*.rb` 会在 Web 服务器重启后自动加载，实现 RCE。

## 原理

- **库的校验只在无参调用时生效**（`lib/zip/entry.rb`）：
  ```ruby
  # Extracts entry to file dest_path (defaults to @name).
  # NB: The caller is responsible for making sure dest_path is safe,
  # if it is passed.
  def extract(dest_path = nil, &block)
      if dest_path.nil? && !name_safe?
          puts "WARNING: skipped #{@name} as unsafe"
          return self
      end
      [...]
  end

  def name_safe?
      cleanpath = Pathname.new(@name).cleanpath
      return false unless cleanpath.relative?
      root = ::File::SEPARATOR
      naive_expanded_path = ::File.join(root, cleanpath.to_s)
      cleanpath.expand_path(root).to_s == naive_expanded_path
  end
  ```
  `name_safe?` 用 `Pathname#cleanpath` + `expand_path` 判断条目名是否相对且不含越界 `..`——只在 `dest_path` 为 nil 时被调用；调用方显式传 dest_path（`entry.extract(path)`）时这个防线完全不发挥作用。
- **`Pathname#+` 的规范化把 `../` 吃掉了**：应用里常见写法是把 `Pathname` 上传目录和 `entry.name` 相加。Ruby `Pathname#+` 会返回 cleanpath 后的路径：
  ```ruby
  irb> parent_directory = Pathname.new("/tmp/random_uuid/")
  irb> parent_directory + "../../path/traversal"
  => #<Pathname:/path/traversal>
  ```
  于是传给 `Entry#extract` 的 dest_path 里已经不含 `..`（变成一个上传目录之外的合法绝对路径），`entry.extract(path)` 又跳过 `name_safe?`，库认为它安全 → 写盘到任意位置。
- **脆弱 Web 解压代码**（原文伪代码）：
  ```ruby
  def unzip(input)
      uuid = get_uuid()
      parent_directory = Pathname.new("#{ENV['uploads_dir']}/#{uuid}")
      Zip::File.open(input[:zip_file].to_io) do |zip_file|
          zip_file.each_with_index do |entry, index|
              next if File.file?(parent_directory + entry.name)
              entry.extract(parent_directory + entry.name)
          end
      end
      Success
  end
  ```
  `parent_directory + entry.name` 在 `extract` 之前就把 `../` 归一化，`extract` 收到的 dest_path 非空 → 不查 `name_safe?`。
- **用法与受影响面**（原文表格）：`entry.extract(path)` 且 path 用户可控 → 受路径遍历影响（yes）；`entry.extract(path)` 但 path 为拼接 → maybe；`entry.extract()`（不传 dest_path，只靠条目名）→ 不受影响（name_safe? 生效）；`entry.extract()` 且条目名不可控 → 不受影响。
- **任意文件写 → Rails RCE**：Rails 启动时会加载 `config/initializers/` 下任意 `.rb` 初始化文件（官方文档）。把恶意 `.rb` 写入该目录后、服务重启即加载执行。生产中 Rails 类通过 eager load/`cache_classes` 缓存，写文件需要重启才生效；原文在本地通过「拒绝服务漏洞 + Web 应用全路径披露」让 Web 服务器重启，从而验证了 zip 缺陷到 RCE 的完整利用。

## 触发条件

- 应用/组件使用 Rubyzip（原文表格标注 v1.2.2 以前）解压不可信的 zip（上传、导入、主题/插件安装、备份恢复等）；
- 代码调用 `entry.extract(dest_path)` 并显式传入路径（典型：`Pathname#+` 或其它会提前归一化 `..` 的路径运算）；
- 解压进程对目标目录有写权限；
- 要 RCE 还需写进会被加载/执行的位置（Rails `config/initializers/*.rb` + 重启、cron、启动脚本等）。

## 利用步骤

1. 审计/定位 Ruby 中的解压点：`Zip::File.open(...)` 遍历条目的 `entry.extract(...)` 调用，确认是否传了 dest_path（尤其 `Pathname + entry.name` 形式）。
2. 用 `evilarc` 或手工 zip API 构造含 `../`（或绝对路径）条目名的 zip 包，条目内容为想写入的文件（如恶意 `.rb`、cron 文件）。
3. 上传/导入触发解压：`Pathname#+` 把 `../` 归一为上传目录之外的路径传给 `extract`；`extract(path)` 跳过 `name_safe?` → 文件落到目标位置。
4. 简单验证：用 `entry.extract(entry.name)` 搭配含 `/tmp/file.txt` 绝对路径条目的 zip（原文 absolutepath.zip）确认能写出 `/tmp/file.txt`。
5. Rails 场景：把 `evil.rb` 写到 `config/initializers/`，配合重启（原文：DoS + 全路径泄露让服务器重启）→ 初始化器被加载 → RCE（原文在本地环境验证）。

## PoC

```ruby
# 1) 原文最简验证脚本：entry.extract(entry.name) 传入 dest_path，name_safe? 不生效
require 'zip'
first_arg, *the_rest = ARGV
Zip::File.open(first_arg) do |zip_file|
  zip_file.each do |entry|
    puts "Extracting #{entry.name}"
    entry.extract(entry.name)
  end
end
```

```text
# 含绝对路径条目的 malicious zip（evilarc 类工具生成）
$ zipinfo absolutepath.zip
Archive:  absolutepath.zip
Zip file size: 289 bytes, number of entries: 2
drwxr-xr-x  2.1 unx        0 bx stor 18-Jun-13 20:13 /tmp/
-rw-r--r--  2.1 unx        5 bX defN 18-Jun-13 20:13 /tmp/file.txt
$ ruby Rubyzip-poc.rb absolutepath.zip
Extracting /tmp/
Extracting /tmp/file.txt
$ ls /tmp/file.txt
/tmp/file.txt
```

```ruby
# 2) Pathname#+ 会把 ../ 规范化掉
parent_directory = Pathname.new("/tmp/random_uuid/")
parent_directory + "../../path/traversal"
# => #<Pathname:/path/traversal>

# 3) 漏洞 Web 解压：entry.extract(parent_directory + entry.name)
parent_directory = Pathname.new("#{ENV['uploads_dir']}/#{uuid}")
entry.extract(parent_directory + entry.name)   # 归一后的越界绝对路径被当作安全目标
```

## 变体与关联

- 变体：`entry.extract(entry.name)`（dest_path = 条目名）直接吃绝对路径条目；`Pathname#+` 换成其它会 cleanpath 的路径拼接（`File.expand_path` 等）同样把 `../` 提前消掉。
- 关联：[[code-analysis-vuln-discovery-default-insecure-archive-extract-api]]（Zip Slip sink 清单中的 Ruby `Zip::File#extract` 一行）、[[web-generic-file-upload-metasploit-zip-import-rubyzip-traversal-cron-rce]]（同根因在 Metasploit 上的 CVE-2019-5624 利用）、[[web-generic-rce-rails-activestorage-cve-2019-5420-marshal-messageverifier-deserialization]]（Rails 另一条 RCE 路）。
- 边界：`entry.extract()` 不传 dest_path 时 `name_safe?` 生效可挡 `..`/绝对路径；调用方在 extract 前做 realpath 前缀检查、或进程对目标目录无写权限时失效；写文件到 Rails 需重启后才加载。

## 检测与防御

- 检测：源码中搜 `Zip::File` + `extract(`、`Pathname.new` 与条目名相加的写法；上传 zip 的条目名含 `..`、绝对路径、反斜杠；监控 `config/initializers/` 与系统 cron 目录的新增文件。
- 防御：解压前对每个条目名与最终路径做 `cleanpath`/`realpath` 并把结果限制在解压根目录内（拒绝绝对路径与 `..`），不要依赖 Rubyzip 的 `name_safe?`；升级 Rubyzip 到已修复版本；不要在 `Pathname` 上直接加不可信条目名；以最小权限进程解压；关键目录（initializers、cron、启动脚本）做文件完整性监控。
