# service-tunnels 配置参考

[English](config.md) | **简体中文**

相关文档：[CLI 参考](cli.zh-CN.md) · [库 API](api.zh-CN.md) · [下载镜像](mirrors.md) ·
[Sites 设计](sites-design.md)

> `docs/` 下的设计/架构文档使用中文（项目工作语言）；面向使用者的参考文档
> ——`README`、`SECURITY`，以及 `docs/config.md` / `docs/cli.md` / `docs/api.md`
> ——以英文为主，并附 `.zh-CN.md` 中文译本。语言规则见 [i18n.md](i18n.md)。

本页说明 service-tunnels **把状态放在哪里**、**哪些文件可由运维编辑**，以及**每个配置项 /
环境变量的含义与优先级**。内容均与 `src/config.ts`、`src/tunnels-config.ts`、
`src/sites.ts`、`src/tools.ts` 核对过。

## 1. 目录

两个目录，均遵循 XDG（Windows 用 roaming / local 两个 app-data 目录）：

| 目录 | 内容 | 性质 |
|---|---|---|
| **configDir** | `service-tunnels.json`、`tunnels.json`、`sites.json`、`ddns.json`、`ipv6-fw-journal.json`、`initial-user.txt` | **固定配置**——可手工编辑，文件 `0600`，目录 `0700` |
| **cacheDir** | `bin/`（下载的工具）、`tmp/`（生成配置、站点状态、日志）、`data/`（SQLite、Redis AOF）、`state.json`、`presets.key`、`daemon.sock` | **下载 + 生成物 + 运行时状态**——可重建（删 `data/` 丢会话/用户；删 `bin/` 需重新下载） |

平台默认值：

| 平台 | configDir | cacheDir |
|---|---|---|
| Linux / macOS | `$XDG_CONFIG_HOME/service-tunnels`（`~/.config/…`） | `$XDG_CACHE_HOME/service-tunnels`（`~/.cache/…`） |
| Windows | `%APPDATA%\service-tunnels` | `%LOCALAPPDATA%\service-tunnels` |

覆盖优先级（从高到低）：

```
1. 构造参数 { configDir, cacheDir }   /  CLI --config-dir <dir> --cache-dir <dir>
2. 环境变量 SERVICE_TUNNELS_CONFIG / SERVICE_TUNNELS_CACHE
3. 平台默认（上表）
```

## 2. configDir 下的文件

| 文件 | 用途 | 由谁写入 |
|---|---|---|
| `service-tunnels.json` | 主配置（§3）：base path/domain、proxy 端口、镜像模板、安全开关、预设、认证凭据档 | `st config set`、预设 UI/API、运行时偏好 |
| `tunnels.json` | 声明式隧道清单（§5） | `st tunnel add/remove` |
| `sites.json` | 认证域（site = provider 实例 + 独立用户库 + 策略，§6） | `st site add/set/remove` |
| `ddns.json` | DDNS 注册表 + profile（由 `ddns` 包维护；`mode ipv6` / `--ddns` 使用） | `st ddns …` |
| `ipv6-fw-journal.json` | `mode ipv6` 打开的主机防火墙规则台账，用于精确撤销 | `st ipv6 …` |
| `initial-user.txt` | 首次安装生成的 break-glass portal 凭据（只打印一次，用完可删） | portal 引导 |

所有文件都是原子写（`tmp` + `rename`）并 chmod `0600`；目录收敛为 `0700`。密钥类
（token、`clientSecret`、预设密文）只留在本目录——cacheDir 的 `state.json` 按设计不含任何秘密。

## 3. `service-tunnels.json` —— 主配置

```jsonc
{
  // ── 虚拟主机 / proxy ───────────────────────────────────────────────────
  "basePath": "",                    // 部署前缀，转发前剥离（/dev/foo → /foo）
  "basePathByProvider": {            // 按 provider 覆盖 base path
    "portal": "/login"               //   （authelia 只允许字母数字；空=每实例随机）
  },
  "baseDomain": "example.com",       // 泛域名基域：proxy 额外返回**无端口** URL
                                     //   <port>[-<label>].example.com —— 把 *.<域名> 指到本机，
                                     //   再反代到 proxy 端口即可完全隐藏端口
  "proxyPort": 4180,                 // proxy 默认传输端口（mode proxy/both）；0=随机

  // ── 工具解析 / 下载 ────────────────────────────────────────────────────
  "toolMirrors": {                   // 按工具的国内镜像模板（详见 mirrors.md）
    "default": ["https://mirror.ghproxy.com/{official}"],
    "frpc": ["https://gitee.com/<你>/frp/releases/download/v{version}/frp_{version}_{platform}_{arch}.{ext}"]
  },
  "preferMirrors": false,            // true=镜像优先于官方源（CN 网络）
  "allowToolDownload": true,         // false=禁止按需下载（只用 PATH/缓存）

  // ── 安全开关 ───────────────────────────────────────────────────────────
  "allowAuthNone": true,             // false=禁止本机无认证暴露
                                     //   （--auth none / 开放 proxy 绑定 / 裸 tcp）——粘性禁

  // ── 已保存的参数组（"存为收藏"）─────────────────────────────────────────
  "tunnelPresets": [
    { "name": "my ngrok", "type": "ngrok", "params": { "token": "enc:v1:…" },
      "createdAt": 0, "updatedAt": 0 }
  ],
  "authPresets": [],

  // ── 认证凭据档（只做表单预填，永远不会压过显式输入）──────────────────────
  "auth": {
    "oidc": {                        // oauth2-proxy 裸路径（向后兼容）
      "issuerUrl": "https://auth.example.com",
      "clientId": "", "clientSecret": "", "cookieSecret": ""
    },
    "oauth2": {                      // oauth2-<变体> provider 的按变体凭据
      "clientId": "", "clientSecret": "", "cookieSecret": "",
      "variants": {
        "oauth2-github": { "clientId": "", "clientSecret": "" },
        "oauth2-keycloak": { "issuerUrl": "https://auth.example.com/realms/myrealm" }
      }
    }
  }
}
```

要点：

- **优先级是 git-config 风格**：显式参数（CLI flag / 库选项）> 环境变量 > 本文件 > 内置默认。
  文件是**最低**优先级的兜底，旧配置不会盖掉调用方刚指定的值。
- **安全开关是粘性禁**：`allowAuthNone` / `allowToolDownload` 任一层为 `false` 即胜出——
  调用方传 `true` 永远无法解除运维通过环境变量/文件设下的禁；单次传 `false` 仍可收紧。
- **预设是密文**：敏感字段用 AES-256-GCM（`enc:v1:<iv>:<tag>:<data>`），密钥在
  `cacheDir/presets.key`（`0600`，首次使用生成）。解密失败按损坏跳过（不致命）。
  `list()` 返回脱敏值，`get()` 返回明文供暴露时合并。
- **`auth.oidc` / `auth.oauth2` 只做表单预填**——`--provider-set` 与表单输入永远优先。
  见 [oauth2-variants.md](oauth2-variants.md)。
- **`auth.enabled` / `auth.provider` / `redis` / `suffixes` / `allowedHosts` 已不存在**：
  认证按**站点**配置（`sites.json`，§6）；proxy 后缀 = 代码默认（`.st.localhost`）+ `baseDomain`；
  Redis 端口每次网关启动随机分配。
- 写入：`st config set <key> <value>`（kebab-case 映射到上面字段）——
  `allow-tool-download`、`allow-auth-none`、`prefer-mirrors`、`base-path`、
  `base-path-by-provider`、`base-domain`、`proxy-port`、`tool-mirrors`。
  `st config show` 打印生效配置（秘密脱敏）；`st config path` 打印解析后的目录。

## 4. 环境变量

| 变量 | 作用 |
|---|---|
| `SERVICE_TUNNELS_CONFIG` / `SERVICE_TUNNELS_CACHE` | 覆盖 configDir / cacheDir |
| `SERVICE_TUNNELS_BASE_DOMAIN` | 逗号分隔的 base domain（首个为主）；效果同 `baseDomain`，优先级更高 |
| `SERVICE_TUNNELS_ALLOW_AUTH_NONE` | `0`/`false`/`off` 禁止无认证暴露（粘性） |
| `SERVICE_TUNNELS_ALLOW_DOWNLOAD` | `0`/`false`/`off` 关闭按需下载工具 |
| `SERVICE_TUNNELS_TOOLPATHS` | JSON 映射 `{"frpc":"/opt/frpc"}`——最高优先级工具路径 |
| `SERVICE_TUNNELS_EXPOSE` | 进程启动即自暴露：`mode=proxy,port=5173,provider=portal`（`k=v,k2=v2`；未知键告警跳过，非法 `mode` fail-closed） |
| `SERVICE_TUNNELS_PORTAL_INITIAL_USER` / `_PASSWORD` | break-glass portal 凭据（仅站点零用户时有效；留空自动生成并写入 `initial-user.txt`） |
| `SERVICE_TUNNELS_TUNNEL_COMMAND_<NAME>` | 注册自定义命令隧道类型（模板可用 `{{token}}` / `{{localport}}`） |
| `SERVICE_TUNNELS_OAUTH2_VARIANT_<NAME>` | 注册自定义 oauth2 provider 变体（`provider=oidc;issuerUrl=…;clientId={{clientId}}`） |
| `SERVICE_TUNNELS_FRPC_SERVER` / `SERVICE_TUNNELS_FRPC_TOKEN` | 隧道配置缺省时的 frpc 默认值 |
| `SERVICE_TUNNELS_BORE_SERVER` / `SERVICE_TUNNELS_BORE_SECRET` | bore 服务端 / 共享密钥默认值 |
| `SERVICE_TUNNELS_NATAPP_TOKEN` | natapp authtoken 默认值 |
| `SERVICE_TUNNELS_CLOUDFLARED_EDGE` | `1` 总是固定 edge IP，`0` 从不固定（默认：必要时才固定） |
| `SERVICE_TUNNELS_CLOUDFLARED_EDGE_IPVERSION` | edge 固定所用地址族（`4` / `6`） |
| `SERVICE_TUNNELS_FACE_MIRROR` | 人脸识别模型镜像基址（portal 生物识别） |
| `SERVICE_TUNNELS_NO_PORT_IDENTITY` | 关闭 HTTP 服务识别（title + favicon 探测） |
| `SERVICE_TUNNELS_ASSISTANT_DIR` | 升级助手状态目录（默认 `~/.svc-assistant`，§11） |

内部变量（由本工具写入子进程环境，非用户配置）：`SERVICE_TUNNELS_ROLE`（辅助角色：
`nginx` / `authelia` / `redis` / 隧道）与 `SERVICE_TUNNELS_MARKER`（实例标记，用于查找并回收辅助进程）。

## 5. `tunnels.json` —— 声明式隧道清单

```jsonc
[
  { "name": "web", "type": "ngrok", "target": 4180 },              // target = nginx 网关端口
  { "name": "api", "type": "frpc", "target": 8080,
    "server": "frp.example.com:7000", "token": "…", "domain": "api.example.com" },
  { "name": "cf1", "type": "cloudflared", "target": 4180 },
  { "name": "ssh1", "type": "ssh", "target": 3000, "host": "my-host.example.com",
    "user": "deploy", "remotePort": 8080 },
  { "name": "bore1", "type": "bore", "target": 3000, "server": "localhost",
    "remotePort": 8080, "token": "rsec_…" },
  { "name": "serveo1", "type": "serveo", "target": 3000 }
]
```

字段（`src/tunnels.ts` 的 `TunnelConfig`）：`name`、`type`、`target`、`domain`、`subdomain`、
`server`、`serverPort`、`token`、`args[]`、`protocol`（`http`/`https`/`tcp`）、
`host` / `user` / `port`（ssh、serveo）、`remotePort`、`targetHost`（如仅监听 IPv6 的应用传 `::1`）、
`vhostPort`（frps）、`publicUrl`（自报实际发布地址）、`env`、`cmd` + `dangerous`（自定义命令隧道）、
`sshGateway`。

隧道配置**只管传输**——没有 `auth` 字段：认证在本地网关侧完成，由 expose（`--auth …`）或站点声明。

## 6. `sites.json` —— 认证域

```jsonc
{
  "default": { "name": "default" },              // 隐式站点，沿用历史存储路径
  "services": {
    "name": "services",
    "provider": "basic",                         // portal（默认）| authelia | basic | token | oauth2-* | 插件
    "auth": true,                                // 该站点虚拟主机默认要求认证
    "basePath": "",                              // 空 = 每实例自动生成
    "policy": "one_factor",                      // one_factor | two_factor | deny
    "domain": "services.example.com",            // 预注册公网域名（同时作为后缀）
    "suffix": "services",                        // 虚拟主机标签 → 5173-services.st.localhost
    "providerParams": {}                         // provider 表单参数（点号键自动嵌套）
  }
}
```

每个站点拥有自己的 provider 实例、用户库、会话密钥与策略，与其他站点零共享。
详见 [sites-design.md](sites-design.md)。

## 7. cacheDir 布局（生成物，运行时托管）

```
cacheDir/
├── bin/                   下载的工具（ngrok、frpc、cloudflared、authelia、nginx…）
├── tmp/
│   ├── nginx/             nginx.conf + access.log / error.log
│   ├── authelia/          configuration.yml、config-tunnels.yml（动态）、users_database.yml
│   ├── basic/             htpasswd（APR1，nginx auth_basic 兼容）
│   ├── portal/            users.json（scrypt）、brute.json
│   └── sites/<site>/      站点级 provider 状态（portal 用户库、session.secret…）
├── data/
│   ├── authelia/          sqlite/authelia.db、notification.txt（filesystem notifier）
│   └── redis/             appendonlydir/（AOF）
├── ssh/                   ssh provider 的主机密钥 / 域名数据（不受 tmp/ 清理影响）
├── ssh-domains.json       ssh provider 域名注册表
├── presets.key            预设密文密钥（AES-256-GCM，0600）
├── state.json             运行时状态（§8，0600）
├── state.json.daemon.log  daemon stdout/stderr 日志
└── daemon.sock            daemon IPC 的 Unix socket（Windows 走 TCP + 每实例密钥）
```

每个 expose 的隔离 nginx 配置在启动前一次生成并通过 `nginx -t` 校验，运行期不 reload/restart。Authelia 的
动态文件（`config-tunnels.yml`）承载 `session.cookies`（已登记域名）与
`access_control`（按域名类别的 `domain_regex`）；静态 `configuration.yml` 刻意不写这两个
section（跨文件不 merge，后加载者整体覆盖）。

## 8. `state.json` —— 运行时状态

```jsonc
{
  "daemon": { "pid": 1111, "ipc": "unix:///home/me/.cache/service-tunnels/daemon.sock",
              "marker": "service-tunnels-1111-k3f9a" },
  "internal": [ { "role": "nginx", "pid": 2345, "port": 4180, "addresses": ["127.0.0.1"] } ],
  "tunnels": { "web": { "pid": 1234, "url": "https://x.ngrok-free.app" } },
  "auth": { "registered": ["alice.ngrok-free.app"] },
  "bindings": [ { "port": 5173, "label": "", "site": "default", "provider": "portal" } ],
  "exposes": [ { "name": "ipv6:39405:", "port": 39405, "mode": "ipv6",
                 "url": "http://[2001:db8::1]:4444" } ],
  "serviceLabels": { "5173": "my vite app" }
}
```

- `daemon`：CLI 模式常驻进程的 pid + IPC 地址（其他命令据此连接）；
- `internal`：辅助端口注册表——`discover` 按它过滤，`st internal list` 输出它；
- `bindings`：持久化的 proxy enrollment（mode proxy/both），daemon 重启后恢复；
- `exposes`：暴露元数据（展示/恢复用，列出一律脱敏）；
- `serviceLabels`：运维自定义服务名（优先于探测到的 title）；
- 进程退出时清理；`st stop-all` 等价。

## 9. 工具解析与镜像

所有命令走同一条解析链：

```
1. 显式路径      toolPaths.<name> 配置 / --tool-paths / SERVICE_TUNNELS_TOOLPATHS
2. 系统 PATH     直接用，不下载
3. cacheDir/bin/ 已下载副本
4. 自动下载      官方源 → 国内镜像依次回退
```

已知工具：`ngrok`、`frpc`、`nginx`、`cloudflared`、`authelia`、`localtunnel`、`bore`、
`natapp`、`oauth2-proxy`。下载后做 `--version` 校验并原子落盘；`st tools list` 查看每个
工具的解析结果与来源，`st tools download <name>` 强制拉取。
`allowToolDownload: false`（或 `SERVICE_TUNNELS_ALLOW_DOWNLOAD=0`）彻底关闭第 4 步。

镜像模板支持三种形态（`candidateUrls` 自动识别）：

1. 含 `{official}` → 前缀包裹（`https://mirror.ghproxy.com/{official}`）；
2. 含版本/平台占位符 → 完整模板（Gitee releases）；
3. 裸前缀 → 直接拼接。

`preferMirrors: true` 时镜像排在官方源之前。可用占位符、公开 Gitee 镜像仓库与更新流程见
[mirrors.md](mirrors.md)。

## 10. 库调用（目录覆盖）

```ts
// 宿主应用想放到自己的目录下（与宿主实例隔离）
const st = createServiceTunnels({
  configDir: path.join(process.env.HOME!, ".pi", "service-tunnels"),
  cacheDir: path.join(process.env.HOME!, ".pi", "service-tunnels-cache"),
});
```

## 11. 升级助手状态目录

`st upgrade …` 与 daemon RPC `upgrade.*` 的锁与历史默认在 `~/.svc-assistant`，可用
**`SERVICE_TUNNELS_ASSISTANT_DIR`** 覆盖（测试、容器、多实例隔离用）：

```bash
SERVICE_TUNNELS_ASSISTANT_DIR=/var/lib/service-tunnels/assistant service-tunnels upgrade status
```

- `upgrade.status` / `upgrade.stop` 与 vendored core（run 目录、lock/history、bin 缓存、
  win-service/win-task/launchd 状态）读取同一变量；`upgrade.run` 派生的子进程继承它，
  整条链路一致。
- 不设置时保持旧路径 `~/.svc-assistant`（向后兼容）。
