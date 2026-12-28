# service-tunnels CLI 参考

[English](cli.md) | **简体中文**

相关文档：[配置参考](config.zh-CN.md) · [库 API](api.zh-CN.md) · [Sites 设计](sites-design.md) ·
[下载镜像](mirrors.md) · 语言规则：[i18n.md](i18n.md)

> `docs/` 下的设计文档使用中文（项目工作语言）；本 CLI 参考以英文为主，并提供本中文镜像。

目录解析优先级：CLI `--config-dir`/`--cache-dir` > `SERVICE_TUNNELS_CONFIG`/`SERVICE_TUNNELS_CACHE` >
平台默认（Linux/macOS 为 `~/.config/service-tunnels` / `~/.cache/service-tunnels`）。
见[配置参考 §1](config.zh-CN.md#1-目录)。

```
service-tunnels <command>
```

## 全局参数

多数命令同样接受 `--config-dir <dir>`、`--cache-dir <dir>` 与 `--json`（在支持的子命令上输出机器可读结果）。

## daemon —— 常驻守护（承载长驻进程）

```
service-tunnels daemon start [--foreground]   # 后台常驻；前台便于调试/容器
service-tunnels daemon stop
service-tunnels daemon status
service-tunnels daemon logs                     # 打印 daemon 日志文件路径
service-tunnels daemon call <method> [--params <json>]   # 任意 daemon RPC
```

nginx/authelia/redis/隧道都是常驻进程；每次 CLI 调用是短命进程，通过 IPC 与 daemon 通信
（POSIX 为 Unix socket，Windows 为 TCP + 每实例密钥）。

- daemon 的 PID 与 IPC 地址写入 `~/.cache/service-tunnels/state.json`（`0600`）。
- 除 `discover`/`status`/`config` 外，操作类命令经 daemon IPC 转发。
- daemon 未运行时，操作类命令提示 `daemon start`（或按各命令说明走自动拉起语义）。
- 库模式（宿主应用）在调用方进程内常驻，不需要 daemon。

## discover —— 端口查询

```
service-tunnels discover                        # 调用方进程树内的监听端口
service-tunnels discover --pid 1234             # 以 pid 1234 为根的后代端口
service-tunnels discover --port 5173            # 某端口是否被“自己的进程树”持有
service-tunnels discover --json
service-tunnels discover --refresh              # 绕过 5s 缓存
```

输出字段：`port, pid, process, cmdline, addresses[]`（通配绑定展开为 `127.0.0.1`/`::1`/局域网 IP）。
框架辅助进程端口（nginx/authelia/redis）**不进 discover**，在 `internal list` 单独查看。

## proxy —— 泛域名反代（局域网，零外部依赖）

```
service-tunnels proxy start [--port <p>] [--suffix <s>] [--base-path <bp>]
                            [--password <pw>] [--foreground]
service-tunnels proxy stop | status
```

- 默认监听 `127.0.0.1:<p>`（默认 4180）；`<端口><后缀>` 虚拟主机映射到对应应用端口
  （`5173.st.localhost → :5173`）；`--suffix` 可重复。
- `--base-path` 在转发前剥离部署前缀（`/dev/foo → /foo`）。
- `--password <pw>` 对开放虚拟主机启用全局 Basic 认证（用户名 `pi`）；不传则该代理不设门。

proxy 只管传输层；把某个端口挂到认证之后要走 `expose --mode proxy`（见下）。

### Host alias —— 把代理当成「只做认证」的一层

不是 `<端口>[-<标签>].<后缀>` 形式的主机也能走代理：在 `<configDir>/host-aliases.json` 里声明后，
请求先按 `site` 做认证，再**原样**（Host 不改）转发到固定端口——后面的应用继续用自己的路由。

```json
[{ "host": "app.example.com",  "port": 20341, "site": "public" },
 { "host": "*.app.example.com", "port": 20341, "site": "public" }]
```

- alias **优先于** vhost 语法：应用自己服务的 `<端口>-<标签>.<域名>` 形式仍会到达应用（否则会被当成
  代理虚拟主机并回 `403 not enrolled`）。
- 精确主机优先于 `*.后缀`；通配**不覆盖**裸后缀。非法条目（主机名不合法、端口越界、site 为空）告警跳过。
- **目标 binding 必须有认证后端**：`port`+`site` 需先用
  `expose <port> --mode proxy --auth <provider> --site <site>` 登记；指向 `--auth none` 的 binding 会被
  拒绝（`403 … has no auth backend`），避免变成为该端口做匿名开放代理。受信内部旁路仍然放行。
- daemon 启动时读取该文件（重启后仍在）；修改后重启 daemon 生效。
- 典型用法：前面放 nginx/隧道把原始 Host 透传进来，代理只负责登录门。

## expose —— 一键公开（tunnel / proxy / both / portmap / ipv6）

```
service-tunnels expose 5173                          # 默认 tunnel 模式，无认证
service-tunnels expose 5173 --tunnel frpc --auth     # frpc + 默认 provider（portal）
service-tunnels expose 5173 --auth basic             # 最简 Basic 认证
service-tunnels expose 5173 --auth oauth2-proxy      # 显式 provider
service-tunnels expose 5173 --auth oauth2-github     # oauth2 变体：凭据来自配置档，零输入
service-tunnels expose 5173 --tunnel ssh --auth --name web
service-tunnels expose stop 5173
service-tunnels expose status
```

默认值：
- **mode**：`tunnel`（公网隧道）。可选 `proxy`（仅本地虚拟主机）、`both`（本地 + 公网，同站点同用户）、
  `portmap`（路由器端口映射）、`ipv6`（IPv6 直连公开，免隧道）。
- **auth**：省略 / `--auth none` = 无认证（受 `allow-auth-none` 约束）；`--auth` = `--auth auto` =
  默认 provider `portal`；也可显式 `basic`、`oauth2-proxy`、`token`、`oauth2-<变体>`、插件名。
- **tunnel**：默认 `ngrok`；`--tunnel <type>` 可选 `frpc`、`cloudflared`、`ssh`、`serveo`、
  `bore`、`natapp`、`localtunnel`、`command`。

### 参数

| 参数 | 含义 |
|---|---|
| `--tunnel-set k=v` | 隧道 provider 参数（如 `subdomain=app`） |
| `--provider-set k=v` | 认证 provider 表单参数（`"oidc.issuerUrl=..."` 自动嵌套） |
| `--portmap-set k=v` | 端口映射探测参数（gateway、method…） |
| `--name <n>` | 公开/隧道名 |
| `--nginx-port <p>` | 网关 nginx 端口（0 = 随机） |
| `--mode tunnel\|proxy\|both\|portmap\|ipv6` | 公开模式 |
| `--ipv6-address <addr>` | 强制指定 mode ipv6 使用的地址 |
| `--site ` | 认证域，缺省 `default` |
| `--proxy-port <p>` | proxy 传输端口 |
| `--base-domain <d>` | 泛域名基域（生成无端口虚拟主机 URL） |
| `--bypass-path <path>` | 可重复；URL 前缀白名单跳过认证（`/health`、`/metrics`），禁止 `/` |
| `--upstream-host <h>` | 发往应用的 Host 头（缺省：浏览器 host） |
| `--upstream-header 'Name: value'` | 可重复；请求头覆盖，`Name:` = 删除 |
| `--strip-prefix <p>` | 转发前剥掉该路径前缀 |
| `--add-prefix <p>` | 剥前缀后再补该路径前缀 |
| `--rewrite-pattern <re>` | 正则路径重写（前缀步骤之后） |
| `--rewrite-replacement <r>` | 正则替换（`$1`..`$9`） |
| `--no-response-rewrite` | 不修正上游 Location/Cookie/X-Forwarded-Prefix |
| `--inject-html <fragment>` | 注入到被代理响应的 HTML 片段 |
| `--inject-position head\|prepend` | 注入位置（默认 `head`） |
| `--allow-tool-download <true\|false>` | 单次覆盖按需下载开关 |
| `--allow-auth-none <true\|false>` | 单次覆盖无认证公开禁令 |
| `--force` | 跳过确认提示 |

`--auth` 语义：裸 `--auth` / `--auth true` = `auto`；`--auth none` = 关闭；其他字符串即 provider 名。

### oauth2 变体（`--auth oauth2-<变体>`）

基于 oauth2-proxy 的声明式 provider 变体——端点/scope 由变体定义固定，凭据放在
`service-tunnels.json`（`auth.oauth2.variants`），页面表单自动预填，公开时零输入：

```
service-tunnels expose 5173 --auth oauth2-github   # 端点/scope 固定；凭据来自配置档
service-tunnels expose 5173 --auth oauth2-keycloak --provider-set issuerUrl=https://auth.example.com/realms/r \
                          --provider-set clientId=myapp --provider-set clientSecret=***
```

自定义变体可用环境变量零代码注册：

```
export SERVICE_TUNNELS_OAUTH2_VARIANT_MYIDP=\
  "provider=oidc;issuerUrl=https://auth.example.com/realms/r;clientId={{clientId}};clientSecret={{clientSecret}}"
service-tunnels expose 5173 --auth oauth2-myidp   # {{token}} 形式为表单参数占位
```

### 认证放行白名单

`--bypass-path <path>` 可重复；命中前缀的 URL 跳过认证直接转发（`/health`、`/metrics`…）。规则：
- 前缀匹配（`/health` 覆盖 `/health/...`）；
- 路径白名单校验（`[a-zA-Z0-9._~/-]`，禁止 `;{}'"\` 空白/换行与 `..`）；
- **禁止 `/`**——它会匹配全部路径导致认证整体逃逸；想完全免认证请用 `--auth none`；
- 白名单路径是**公开可达**的——只放行确实无需认证的端点。

### 输入校验

所有隧道参数在 `start()` 与 daemon RPC 双入口 fail-closed 校验（见
[input-validation-security.md](input-validation-security.md)）：
- ssh `host`/`user` 以 `-` 开头（选项注入 → 本机 RCE）一律拒绝；
- token/server/domain 含换行/控制字符（frpc INI 注入）拒绝；
- 隧道名禁止路径分隔符（路径穿越）；端口 1–65535；
- `--type command` 是唯一经 shell 执行的类型——CLI 提交必须显式 opt-in（`dangerous: true`），
  daemon RPC 缺该字段即拒绝，UI 需确认对话框；
- 占位符值（`--set`/表单/默认值）一律单引号转义后注入 shell（`'`→`'\''`），
  `;`/`|`/`$`/反引号/空格全部惰性；控制字符（含 NUL）在两处入口 fail-closed 拒绝；
- `tunnel add --type ngrok --token <authtoken>` 的 token 经 `NGROK_AUTHTOKEN` 环境变量注入
  （不经 argv/shell），未认证的 ngrok 不会 ERR_NGROK_4018；
- `--arg <a>` 原样透传——显式特性，不做内容过滤。

URL 声明：隧道输出中出现 `ST_TUNNEL_URL:<url>`（容忍 `=`/空格分隔、引号、CRLF）即视为显式声明，
优先于输出解析；无 scheme 的 `host:port` 补 `http://`，`tcp://` 原样保留。典型写法
`echo ST_TUNNEL_URL:https://myapp.example.com && <真实隧道命令>`。进程非零退出会撤销该 URL（不报假成功）。

## run — 启动命令并公开它监听的端口

```
service-tunnels run -- npx -y @aiti-ai/pi-web --port 12345
service-tunnels run --tunnel frpc --auth -- pnpm dev
service-tunnels run --port 5173 --wait 60000 -- vite --port 5173
service-tunnels run --no-expose -- npm start        # 只启动，不公开
```

**`--` 之后**的一切原样交给子进程（不做 shell 改写），所以子进程自己的参数不会和
`service-tunnels` 的参数冲突。公开相关选项与 `expose` 完全一致（`--tunnel`、
`--tunnel-set`、`--auth`、`--provider-set`、`--mode`、`--site`、`--proxy-port`、
`--base-domain`、`--bypass-path`、`--inject-html`、`--name`…）。

> **`--tunnel` 不会自动带认证**。与 `expose` 一样，`run` 不写 `--auth` 就是**无认证**公开
> （受 `allow-auth-none` 开关约束）。凡是要上公网的，请显式加 `--auth auto`（默认 provider）或
> 指定 provider——`examples/vue-demo` 的脚本就是 `--tunnel localtunnel` 配 `--auth auto`。

### 端口怎么定

1. `--port <p>` —— 显式指定，优先于探测（仍会等端口可连）；
2. 否则在**子进程树**里找「启动前不存在」的监听端口（隔壁常驻 dev server 永远不会被误认领）；
   `npx`/`pnpm` 会派生出多层子进程，整棵子树都会被扫描；
3. 命中多个 → 取端口号最小的，完整候选列表打到 stderr；
4. `--wait`（默认 30000ms）内等不到 → 杀掉子进程并以 1 退出；子进程先退出则透传它自己的退出码。

### 选项

| 选项 | 含义 |
|---|---|
| `--port <p>` | 应用端口（跳过探测） |
| `--wait <ms>` | 就绪等待上限，默认 `30000` |
| `--keep` | 子进程退出后保留隧道（打印记录名，便于之后手动停） |
| `--no-expose` | 只启动不公开（不需要 daemon） |
| `--cwd <dir>` | 子进程工作目录 |
| `--app-env k=v` | 子进程额外环境变量（可重复；省去 POSIX 才有的 `VAR=x cmd` 写法）。Windows 下命令行含 `%` 会被拒绝：cmd.exe 在双引号内也会展开 `%VAR%`，所以 `run` 直接 fail-closed 而不是悄悄替换成机器环境变量 |

### 生命周期与收尾

前台附随：命令与子进程同生共死。子进程退出或按 Ctrl-C 时，**整棵子进程树**会被杀掉
（POSIX 进程组 → SIGTERM，必要时 SIGKILL；Windows `taskkill /T /F`），并停掉本次公开
（`--keep` 除外）。命令的退出码即子进程退出码（SIGINT 时为 `130`）。

输出：带 `--json` 时子进程 stdout/stderr 转到 stderr，最终摘要（port / url / 记录名）以单个
JSON 对象打到 stdout；否则公网（或本地）URL 单独占最后一行的 stdout，可直接管道使用。

> 就绪等待是**一次性、有界**的启动窗口（不用 `setInterval`、不做常驻状态轮询）——
> 设计说明见内部方案文档。

## login / logout —— 通用命令行登录

```
service-tunnels login <type> [--variant <name>]   # 执行声明的登录命令
service-tunnels login <type> --status [--json]    # 是否已安装 / 已登录 / 账号
service-tunnels logout <type> [--json]            # 清除 CLI 缓存的登录态
```

登录命令来自 `TUNNEL_LOGIN`（隧道类型 → `{tool, loginArgs, variants?, statusArgs, logoutArgs}`）——
CLI 里没有按服务商分支的逻辑。`login <type>` 实时输出命令日志、高亮提取到的验证地址与验证码，
并用状态探针校验结果。登录态由该 CLI 按系统用户缓存，之后同类型隧道全部复用。
网页面板在隧道类型声明了登录规格时展示同一通用流程。

示例（`devtunnel`，变体 `github`/`microsoft`）：

```
service-tunnels login devtunnel              # devtunnel user login -d -g
service-tunnels login devtunnel --variant microsoft   # devtunnel user login -d -e
service-tunnels login devtunnel --status
service-tunnels logout devtunnel
```

`devtunnel` 细节：缺失时自动下载 CLI 二进制（约 57 MB）；`expose --tunnel devtunnel` 启动
`devtunnel host -p <target> --protocol http --allow-anonymous --host-header unchanged
--origin-header unchanged`（`--tunnel-set expiration=2d` 可设有效期）。

## tunnel —— 隧道清单管理

```
service-tunnels tunnel list [--json]
service-tunnels tunnel add web --type ngrok --target 4180 [--domain x.ngrok-free.app]
service-tunnels tunnel add api --type frpc --target 8080 [--auth authelia]
service-tunnels tunnel add ssh1 --type ssh --target 3000       # ssh -R 80:127.0.0.1:3000 serveo.net
service-tunnels tunnel add lt1 --type localtunnel --target 5173 [--domain x]
service-tunnels tunnel add b1 --type bore --target 5173 [--server localhost] [--remote-port 8080] [--token rsec_…]
service-tunnels tunnel add nat1 --type natapp --target 5173 --token <authtoken>   # natapp.cn 国内穿透
service-tunnels tunnel add ssh2 --type ssh --target 5173 --host localhost --user <you> --remote-port 8080
service-tunnels tunnel add cf1 --type cloudflared --target 4180
service-tunnels tunnel start|stop|remove <name>
```

`target` 是隧道转发到的本地端口——开认证时通常是 nginx 网关端口（认证在网关侧，与隧道工具解耦；
隧道配置里没有 `auth` 字段）。

已知类型：`ngrok`、`frpc`、`cloudflared`、`ssh`、`serveo`、`localtunnel`、`bore`、`natapp`、`devtunnel`（需先 `login devtunnel`）、`easytier`、`tailscale`、`command`。

`tailscale` 驱动系统 Tailscale CLI（不会下载）：先安装 Tailscale 并 `tailscale up`；Linux/macOS 上先一次性授 operator（`sudo tailscale set --operator=$USER`），`serve`/`funnel` 就不需要 root。`easytier` 是手机接入 provider（本地设置页 + 门户配对，没有公网 URL）。

## internal —— 框架辅助端口

```
service-tunnels internal list [--json]
```

框架自己拉起的 nginx/authelia/redis 端口——不进 `discover` 结果；供健康检查或 UI 展示“框架服务”。

## tools —— 工具解析与下载

```
service-tunnels tools list                  # 所有工具 + 当前解析（path / 缓存 / PATH / -）
service-tunnels tools resolve frpc          # 只解析，不下载
service-tunnels tools download ngrok        # 缺失时手动下载（官方 → 镜像，落到 bin/）
service-tunnels tools path authelia
```

解析链：`toolPaths.<name>` 配置 / `SERVICE_TUNNELS_TOOLPATHS` > 系统 PATH > `cacheDir/bin/` > 自动下载。
已知工具：`ngrok`、`frpc`、`nginx`、`cloudflared`、`authelia`、`localtunnel`、`bore`、`natapp`、
`devtunnel`、`oauth2-proxy`。下载后做 `--version` 校验并原子落盘；`allowToolDownload false`（或
`SERVICE_TUNNELS_ALLOW_DOWNLOAD=0`）彻底关闭第 4 步。镜像在 `service-tunnels.json` 的 `toolMirrors`
配置——见 [mirrors.md](mirrors.md)。

## gateway —— 认证基础设施（每 expose 独立 nginx + 共享 Authelia/Redis）

每个 HTTP(S) expose 在启动隧道前都会起一个独立的隔离 nginx 网关；没有共享网关、reload 或重启命令。
`expose` 另支持 `--ready-timeout <ms>`（本地 app 端口就绪等待窗口，默认 5000ms）。
框架托管的 nginx/authelia/redis 端口出现在 `internal list`，不进 `discover`。

## site —— 认证域

```
service-tunnels site list
service-tunnels site show <name>
service-tunnels site add services [--provider basic] [--auth true|false] [--base-path /p]
       [--policy one_factor|two_factor|deny] [--domain d.example.com] [--suffix services]
       [--provider-set k=v ...]
service-tunnels site remove <name>
```

站点 = 一个 provider 实例 + 独立用户库 + base path + 策略（可选域名/虚拟主机标签），与其他站点
完全隔离。隐式 `default` 站点始终存在并沿用历史存储路径。详见 [sites-design.md](sites-design.md)。

## ssh —— ssh provider 的域名与密钥（M0b-ssh）

```
service-tunnels ssh domain list | create <name> --forward-port <p>
       [--ssh-port <p>] [--reverse-port <p>] [--host <h>] | remove <name>
service-tunnels ssh key list|add|generate|remove
service-tunnels ssh host fingerprints [--domain <d>] [--public-key <k>] [--fingerprint <fp>]
       [--type ed25519|rsa|ecdsa] [--bits <n>] [--count <n>] [--comment <c>]
```

站点级公钥认证：任何经该站点 ssh 域名隧道进来的协议，只对该域名下登记的密钥授权。
数据在 `cacheDir/ssh/`（不受 `tmp/` 清理影响）与 `cacheDir/ssh-domains.json`。

## auth —— 用户、token、2FA、生物识别

```
service-tunnels auth user list [--provider portal|authelia|basic|all] [--site ]
service-tunnels auth user add <name> [--password <pw>] [--display-name <n>]
       [--provider basic|authelia|all] [--site ]
service-tunnels auth user set-password <name> [--password <pw>]
       [--provider ...] [--site ]
service-tunnels auth user remove <name> [--provider ...] [--site ]

service-tunnels auth token list [--provider token|all] [--site ]
service-tunnels auth token create [--description "ci api"] [--expires +7d] [--site ]
service-tunnels auth token revoke <id> [--site ]

service-tunnels auth totp enroll <name> [--provider portal] [--site ] [--label <label>]
service-tunnels auth totp disable <name> [--site ]
service-tunnels auth totp status <name> [--site ]

service-tunnels auth biometric status|disable|enroll-url <name>
       [--method face|voice] [--provider portal] [--site ]
```

- `provider=all`（默认）覆盖所有自建用户库的 provider：
  `authelia` → `users_database.yml`（argon2）；`basic` → APR1 `htpasswd`；`portal` →
  `users.json`（scrypt）。`list` 返回时密码类字段一律脱敏。
- token 格式：`st_` 前缀的 Bearer token，创建时只显示**一次**；客户端用
  `Authorization: Bearer <token>` 请求——无登录页、无 Cookie。服务端只存 SHA-256 哈希；
  过期 token 惰性清除。
- `--expires` 接受 ISO 日期（`2030-01-01`）、相对时长（`+2h`、`+30d`、`+1y`）或
  `never`（缺省）；`--site` 作用于单个认证域，缺省 `default`。
- portal 首次登录的 break-glass 用户由 `expose` 的初始化创建（写入配置目录的
  `initial-user.txt`），或由 `auth user add` 创建；2FA 在首次口令登录后注册。

## authsetup / authonly —— 仅认证模式（给外部 nginx 用 auth_request）

`authsetup` 生成脚本与 nginx 片段，构建**仅认证网关**（无隧道进程、无管理界面，攻击面更小）：

```
service-tunnels authsetup [--admin-port <p>] [--auth-port <p>] [--base-path <p>]
       [--site ] [--listen <ip>] [--policy one_factor|two_factor|deny]
       [--bin-dir <dir>] [--out <dir>] [--with-systemd] [--force]
```

产物：
- `auth-admin-<base>.sh` —— Web 管理界面（用户/站点）；
- `auth-server-<base>.sh` —— 仅认证前台服务（systemd `ExecStart`）；
- `nginx-auth-<base>.conf` —— nginx `auth_request` 接入片段；
- `auth-server-<base>.service` —— systemd unit；
- `fail2ban-auth/jail-<base>.conf` —— 可选的 fail2ban 过滤器与 jail。

生命周期：先跑 `auth-admin-*` 创建用户/站点，再跑 `auth-server-*` 生产运行；调整时先停认证服务，
开 admin UI 改完再启。

```
service-tunnels authonly start [--port <p>] [--base-path <p>] [--site ]
       [--listen <ip>] [--policy <p>]
service-tunnels authonly stop   [--site ]
service-tunnels authonly status [--site ]
```

portal 自带防暴力破解（按账号+IP 的滑动窗口：5 次失败/5 分钟 → 封 15 分钟，重复封禁指数升级；
`brute.json` 持久化；失败统一返回普通 401，不泄露用户是否存在；scrypt 恒时校验；登录口令经
RSA-OAEP 一次性公钥加密传输）。fail2ban 在 nginx 层更早丢弃攻击 IP。

## ddns —— DDNS 集成

```
service-tunnels ddns list | add <name> --provider <cloudflare|dnspod|aliyun|duckdns>
       --record <fqdn> --zone <z> [--token <t>] [--secret ]
       [--access-key-id <k>] [--ttl <n>] [--interval <sec>] | remove <name>
service-tunnels ddns update [--name <n>] [--loop] | ip
service-tunnels ddns provider-profile-add <name> --provider <p> [--token <t>]
       [--secret ] [--zone-id <zid>]
service-tunnels ddns profile-add <name> --provider-profile <pp> --zone <z>
       [--record <r>] [--txt-name <tn>]
service-tunnels ddns entry-add <name> --profile <p>|(--provider-profile <pp> --zone <z>)
       --kind portmap|tunnel [--follow-tunnel <t>] [--ip] [--txt] [--cname] [--txt-url]
service-tunnels ddns registry-list
```

配置在 `~/.config/service-tunnels/ddns.json`（`0600`），形状与 `ddns` 包注册表一致。
见 [ddns-integration.md](ddns-integration.md)。

## portmap —— 路由器端口映射（mode portmap）

```
service-tunnels portmap probe [--gateway <ip>]   # UPnP / NAT-PMP / ssh-router 发现
service-tunnels portmap list                       # 当前映射
service-tunnels portmap stop <key>                 # 撤销一条映射
```

后端链：UPnP → NAT-PMP → ssh-router，带半衰期续租；外网 IP 与网关持久化，以便重启后续租。
见 [portmap-analysis.md](portmap-analysis.md) 与 [stun-punchthrough-design.md](stun-punchthrough-design.md)。

## ipv6 —— 公网 IPv6 诊断与直连公开（mode ipv6）

```
service-tunnels ipv6 diagnose | list | stop <key>
```

无隧道、无路由器映射：机器若有公网（全球单播）IPv6 时，`expose --mode ipv6`
直接在 `[<v6>]:<端口>` 上绑本地传输端口。为传输打开的防火墙规则记在
`cacheDir/ipv6-fw-journal.json`，方便精确撤销。见 [ipv6-direct.md](ipv6-direct.md) /
[ipv6-direct-expose-design.md](ipv6-direct-expose-design.md)。

## status / config / stop-all / ui

```
service-tunnels status [--json]      # 总览：进程、隧道、URL、认证
service-tunnels stop-all             # 优雅关闭 daemon 与全部子进程
service-tunnels config path          # 打印解析后的 configDir / cacheDir
service-tunnels config show          # 生效配置，秘密脱敏
service-tunnels config get|set <key> [<value>]
                                     # key: allow-tool-download | prefer-mirrors | allow-auth-none
                                     #      | base-path | base-path-by-provider <prov:path>
                                     #      | base-domain <domain> | proxy-port <port>
                                     #      | tool-mirrors <tool:url>
service-tunnels ui [--port <p>] [--no-browser] [--auth auto|none|<provider>] [--site <s>] [--ui-host <h>] [--listen <addr>]
```

## ui —— 网页管理面板（默认必须登录）

面板能建用户、改密码、读 token，所以**默认挂在 forward-auth 认证门后面**：内建 `portal`
provider 以 auth-only 服务形式运行，每个请求都要过它的 authz 探针。

```
$ service-tunnels ui
UI auth: portal gate on 127.0.0.1:44733/portal-dizzy-dragon (site=default) — sign in before the panel opens
UI server listening on http://127.0.0.1:4181
```

- 未登录的页面请求 → `302` 到 `<basePath>/login?next=<原页面>`；
- 未登录的 `/api/*` → `401` JSON（带上同一个登录地址，fetch 永远拿不到登录页 HTML）；
- 认证门 basePath 下的路径（登录页、`POST /login`、2FA、登出）原样转发给 provider，
  它自己的表单防护与限流照旧生效；
- provider 不可达 → **fail closed**（403/503），不会"降级成开放面板"；
- Host 白名单（默认仅回环）与会话级 CSRF token 仍然叠加生效。

全新安装首次登录用 portal 启动时打印的 **break-glass** 用户（也存到 `<configDir>/initial-user.txt`），
一旦建了真实用户即失效（`service-tunnels auth user add <name> --password <pw>`）。用户库与被公开
应用共用，但 cookie 按 host 隔离——面板和 vhost 各登录一次。

| 选项 | 含义 |
|---|---|
| `--auth auto\|none\|<provider>` | 默认 `auto` = portal 认证门；`none` = **显式**关闭（仅回环 + Host 白名单 + CSRF）；其他 provider 会被拒绝——请用 `expose --auth <provider>` 把那种网关挂在面板前面 |
| `--site <s>` | 认证域（默认 `default`） |
| `--port <p>` / `--no-browser` | 面板端口（默认 4181）/ 不自动开浏览器 |
| `--ui-host <h>` | 额外允许的 `Host` 头。**它只是 Host 白名单，不会改监听地址**：反代/隧道转发到回环端口时会带上自己的外部 Host，正是这里要放行的对象 |
| `--listen <addr>` | 绑定地址（默认 `127.0.0.1`）。写 `0.0.0.0`/`::`/具体 IP 才接受远程连接——刻意做成独立开关，让「接受哪个 Host」和「谁能连」互不牵连。绑到回环之外时请保持认证门开启 |
```

## upgrade —— 升级助手

```
service-tunnels upgrade run --config <upgrade.json> [--yes] [--manager <id>]
       [--no-expose] [--expose <mode>] [--port <p>] [--max-runtime <t>]
       [--resume|--abort] [--cleanup-config]
service-tunnels upgrade prefetch --config <cf> [--detach] [--json]
service-tunnels upgrade prefetch status [--json]
service-tunnels upgrade status [--json]
service-tunnels upgrade version
service-tunnels service install|uninstall|start|stop|restart|status|logs|enable|disable
       --config <upgrade.json> [--manager <id>] [--tail <n>]
```

助手状态默认在 `~/.svc-assistant`，可用 `SERVICE_TUNNELS_ASSISTANT_DIR` 覆盖
（见[配置参考 §11](config.zh-CN.md#11-升级助手状态目录)）。

