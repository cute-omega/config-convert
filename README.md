# Sheas Cealer 转 Dev-Sidecar 的配置转换器

把Sheas Cealer的配置文件转换成Dev-Sidecar的配置文件，并支持与其他Dev-Sidecar配置合并。目前由GitHub Actions自动执行，当前每8小时更新一次配置。配置id为`io.github.cute-omega`。

## 用法

本仓库产出**两份配置**，按需选择其一填入dev-sidecar的个人远程配置，然后点击“更新远程配置”以立即生效。之后dev-sidecar会在每次启动时自动更新配置。

| 配置 | metaInfo.id | 地址 |
| --- | --- | --- |
| 标准版 | `io.github.cute-omega` | <https://cute-omega.github.io/other-assets/ds-config.json> |
| DNS 版 | `io.github.cute-omega.dns` | <https://cute-omega.github.io/other-assets/ds-config-dns.json> |

标准版只使用上游配置提供的 IP；DNS 版额外把 `server.intercepts` 中域名经**可信 DNS** 解析得到的 IP
补进 `server.preSetIpList`。两份配置**只有 `metaInfo.id` 与 `server.preSetIpList` 不同**，其余内容完全一致；
DNS 版只**补充**缺失的条目，不会覆盖上游已提供的 IP。

两者的 `metaInfo.id` 刻意不同，dev-sidecar 会视作两个独立配置，可以分别加载、互不覆盖。

> ⚠️ DNS 版必须依赖**无 DNS 污染的环境**解析，因此**默认不生成**，只在 CI 上显式传 `--dns` 时才产出。
> 被墙域名在受污染的网络上会被解析到随机假 IP，所以本地运行**不要**加 `--dns`，也不要用中国大陆网络自行重建该文件。

**注意**：即使是可信节点获取的IP，也可能被封锁，无法保证所有IP在本地都可用，使用这些IP可能增加本地验证IP可用性的访问延迟。

## 脚本当前工作流

`(manual.config + sheas_cealer.config + 8odream.config + official.config) - excluded_domains`

`manual.config`是[本仓库手动配置的收尾设置文件](https://github.com/cute-omega/config_convert/blob/main/assets/manual_config.json5)，包含一些额外的配置调整。

`sheas_cealer.config`转换自[SpaceTimee/Cealing-Host](https://github.com/SpaceTimee/Cealing-Host)

`8odream.config`来自[8odream/Dev-sidecar-8odream-config](https://github.com/8odream/Dev-sidecar-8odream-config)

`official.config`来自[Dev-Sidecar内置的默认远程配置地址](https://gitee.com/wangliang181230/dev-sidecar-config)

**注意**：示范中的加法不满足交换律，从左向右结合。左边的配置效力高于右边的。

### ECH 域名的预设 IP 以权威层为准

上游配置（Sheas Cealer 等）给出的 IP 是给 hosts 工具用的，可能早已失效，也不适配
dev-sidecar 的 ECH 策略。更麻烦的是 dev-sidecar 的匹配顺序：精确键和 `*.domain`
快速匹配优先于官方配置里的正则键（如 `^(.+\.)?x\.com$`），所以上游的旧 IP 会把
官方 IP 盖掉。

典型事故：Sheas 把 `x.com` / `*.x.com` 指向 Fastly `151.101.2.146`，盖掉了官方的
Cloudflare `172.67.172.22`；本机访问 x.com 时 ECH 握手打到不支持共享 ECH 配置的边缘，
表现为 408 或长时间超时。

脚本在合并前会调用 `reconcile_ech_preset_ips`，以 `manual_config` + 官方配置作为权威层，
对 `server.dns.ech.preSetIpDomains` 里**真正会使用预设 IP** 的域名：

- 上游键与官方生效键同名时，用官方的值整体替换（丢掉上游追加的 IP）；
- 上游的精确键或 `*.domain` / `*domain` 快速匹配键优先级更高时，删除该键，让官方键接管；
- 官方没有预设 IP 的 ECH 域名，允许上游补充。

合并完成后还会执行 `find_ech_preset_ip_conflicts` 自检；只要还有 ECH 域名没有用上权威层
的预设 IP，脚本会打印 `::error::` 并以非 0 退出，阻止把错误配置发布出去。官方配置拉取失败、
走回退产物时仍会做对齐，但不做硬失败（此时无法证明回退产物本身正确），并会在 `updateLog` 里标注。

#### 上游规则的临时排除

`assets/excluded_domains.json5` 会按 key 全局删除。当前临时排除 `x.com`、`*.x.com`，
让官方正则 `^(.+\.)?x\.com$` 的 `172.67.172.22` 接管。上游修复后删除这两行。

不要把 `*twitter.com`、`*twimg.com` 加进这个列表：它们和官方预设 IP 同名，全局删除会把官方的
`172.67.172.22` 一起删掉。这两个域名的 Fastly IP 由上面的 ECH 对齐逻辑剔除，官方预设保留。

#### 共享 ECH 配置的自动刷新

`server.dns.ech.sharedConfig` 是 Cloudflare 共享 ECHConfigList 的快照，Cloudflare 会轮换它。
每次生成配置时，脚本都会用 `server.dns.ech.dns`（默认 `cf-DoH`）和内置的可信 DoH 并发查询
`server.dns.ech.publicName` 的 HTTPS(65) 记录，取 `ech=` 参数写回 `sharedConfig`。

- 查询成功：更新为当前值；
- 查询失败或网络被重置：保留原值并记一条警告，不阻断构建；
- 这个值只是启动兜底：Android 内核在 ECH 被拒时会再查一次并重试，桌面内核按 TTL 实时查询。

因此不需要额外的命令行开关。

传 `--dns` 时，脚本**在标准版之外再**产出一份 **DNS 版**：把结果深拷贝一份，用可信 DNS（`header.TRUSTED_DNS_SERVERS`，
默认 Cloudflare / Google / Quad9 及两个 DoH）并发解析 `server.intercepts` 中可解析的域名
（跳过 `*.x.com`、`^/Homebrew/.*$` 这类通配符与正则键），把得到的 IP 补进 `server.preSetIpList`。
已有的 `preSetIpList` 键**同时按正则与 glob 两种写法**参与覆盖判定，已被覆盖的域名不会重复添加。
DNS 整体不可用时只记一条警告，该份产物退化为与标准版相同的内容，不会中断构建。

传 `--probe` 时，脚本会在合并完成后实测每一条**改写了 SNI** 的规则：用规则里的 SNI 连目标 IP
（优先用 `preSetIpList` 里的 IP），读回证书并校验证书链；若真实域名不在证书 SAN 里，就从 SAN 里挑一个
能通过校验、且与真实域名关系最近的名字写进 `verifyHost`。这样证书链仍然校验，只是比对对象换成上游
实际签发的那张证书 —— 这是 dev-sidecar 2.3.4（#745）之后 `sni` 不再隐式关闭证书校验的正确适配方式。
探测依赖干净网络（GitHub Actions 节点），本地被墙/受污染时失败条目会保持原样；只有证书链校验通过的
证书才会被采纳，因此不会把劫持证书里的域名写进配置。

标准版**始终**生成；DNS 版默认不生成 —— 只有无污染环境（CI，见「用法」中的两个地址）才应传 `--dns`。

代码已经得到优化，更方便的支持扩展其他所需合并的配置文件。

## 本地运行

尽管这看起来是显而易见的，我们仍然给出运行脚本的步骤。

```bash
git clone https://github.com/cute-omega/config_convert.git
cd config_convert
pip3 install -r requirements.txt
python3 src/main.py
```

最好用`uv sync`同步环境，`requirements.txt`未必及时更新。

### 命令行参数

| 参数 | 说明 |
| --- | --- |
| `--debug` | 输出调试日志 |
| `--xget` | 额外合并 `assets/xget_config.json5` 的 Xget 全平台加速规则（默认不启用） |
| `--dns` | **额外**生成含可信 DNS 解析 IP 的第二份配置（基础配置始终生成；仅应在无污染环境使用，见上文「用法」中的说明） |
| `--probe` | 实测改写 SNI 的规则：用规则里的 SNI 连目标、读回证书，证书与真实域名不匹配时补 `verifyHost`（需干净网络，CI 使用；本地被墙环境下失败的条目保持原样） |

### 类型检查

仓库自带 `pyrightconfig.json`（已指向 `.venv`，`pythonVersion` 为 3.14），在项目根目录直接运行即可，无需额外参数：

```bash
pyright         # 未全局安装可用 npx pyright；Pylance/VSCode 会自动读取该配置
```

### 单元测试

```bash
python -m unittest discover -s tests -v
```

`tests/test_ech_preset.py` 覆盖 ECH 预设 IP 的两个回归点：值为 `null` 的禁用键必须被
`match_preset_key` 跳过；`^foo\.x\.com$` 这类上游正则不能覆盖 ECH 子域名的官方预设 IP。

## 开发

请Fork dev分支，更新也请向dev分支发PR。

推送PR前请在本地测试无bug后进行。

main分支仅用于生产用途。

## GitHub Actions 配置

本仓库使用GitHub Actions自动运行配置转换并推送到main分支。由于main分支有分支保护规则，工作流使用Personal Access Token (PAT)来绕过这些规则。

### 所需的Secrets配置

- `PAT`: 具有repo权限的Personal Access Token，用于向main分支推送更改
