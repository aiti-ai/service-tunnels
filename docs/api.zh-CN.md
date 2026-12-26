# service-tunnels 库 API 参考

[English](api.md) | **简体中文**

相关文档：[配置参考](config.zh-CN.md) · [CLI 参考](cli.zh-CN.md) · [Sites 设计](sites-design.md) ·
语言规则：[i18n.md](i18n.md)

npm 包 `service-tunnels` 是零运行时依赖的 Node 库 + CLI。全部公开 API 从包入口导出：

```ts
import {
  createServiceTunnels,
  discoverPorts,
  stripBasePath,
  extractTunnelUrl,
  expandListeningAddresses,
  decodeIpv4,
  decodeIpv6,
  parseLsofAddress,
  parseNetstatAddress,
  type Options,
  type TunnelConfig,
  type TunnelInfo,
  type ServicePortInfo,
} from "service-tunnels";
```

`createServiceTunnels` 返回 `st` 对象，其命名空间如下文档。目录解析优先级：
构造参数 `{configDir, cacheDir}` > `SERVICE_TUNNELS_CONFIG`/`SERVICE_TUNNELS_CACHE` >
平台默认（Linux/macOS 为 `~/.config/service-tunnels` / `~/.cache/service-tunnels`；
Windows 为 roaming/local app-data）。详见[配置参考 §1](config.zh-CN.md#1-目录)。

## 工厂：`createServiceTunnels(options)`

```ts
const st = createServiceTunnels({
  /** 固定配置目录（可编辑，文件 0600）。 */
  configDir: "...",
  /** 缓存目录：下载、生成物、运行时状态。 */
  cacheDir: "...",
  /** 子进程环境标记前缀（默认 "service-tunnels"）。 */
  marker?: string,
  /** 文本 HTML 代理响应中在 `</head>` 前注入的通用响应注入钩子。 */
  transformResponse?: (info: {port:number;url:string;method:string}) => string | {html:string; position?:"head"|"prepend"} | null,
  /** 隧道边缘路径（Node 代理不经过）的 nginx 网关静态注入。 */
  inject?: string | GatewayInject,
  /** 注入自定义 auth provider（factory → type，按类型去重）。 */
  authPlugins?: AuthProviderFactory[],
  /** 显式工具路径 `{tool: path}`；优先于 PATH 和缓存。 */
  toolPaths?: Record<string,string>,
  /** 按工具的中国镜像模板（见配置参考 §3）。 */
  toolMirrors?: Record<string,string[]>,
  /** 镜像优先于官方源（CN 网络）。 */
  preferMirrors?: boolean,
  /** 允许按需下载工具（默认 true）。 */
  allowToolDownload?: boolean,
  /** 启动父进程死亡守护（默认 true）。 */
  guardian?: boolean,
  /** spawn 时使用的 Node 二进制。 */
  nodePath?: string,
  /** 用户的泛域名基域；portal+authelia 登录路径在 deployBasePath 下合并。 */
  baseDomain?: string,
  /** 作为代理后缀附加的额外基域（首个为主）。 */
  baseDomains?: string[],
  /** 嵌入方的部署 base path（如 "/dev"），转发前剥离应用路径。 */
  deployBasePath?: string,
  /** 禁止无认证公开（"none"）；任一层 false 即粘性生效。 */
  allowAuthNone?: boolean,
  /** 接入已有 daemon，而非在进程内管理辅助进程。 */
  connectDaemon?: string,
});

await st.init();    // 建目录、读配置、从 state.json 恢复存活进程
await st.shutdown(); // 停全部子进程（进程退出时也会自动清理）
```

## `st.proxy` —— 泛域名反代

```ts
create(opts?: {
  port?: number;              // 监听端口（默认 4180；0 = 随机）
  suffixes?: string[];        // 虚拟主机后缀（默认 [".st.localhost"]）
  allowedHosts?: string[];    // 公网部署域名（<port>.<host> 同样接受）
  basePath?: string;          // 转发前剥离（/dev/foo → /foo）
  password?: string;          // Basic 密码门（空 = 关闭）
  rootPid?: number;           // 发现根 pid（CLI 场景为用户 shell 进程）
  refresh?: boolean;          // 每次白名单检查强制重扫（绕过 TTL）
}): http.Server
parseHost(host: string | undefined): ServiceHostMatch | null   // "<port>.<suffix>" → {port, suffix}
```

允许列表 = 发现缓存：未发现的端口返回 403；SSE/流式无缓冲直通；WebSocket
升级转发（101 + 数据帧）；保留 Host 头，让应用生成的绝对 URL 用虚拟主机名。

`create()` 是底层传输；`st.proxy.start(...)` 是 `expose --mode proxy/both` 用的
D4 包装传输。

## `st.tunnels` —— 隧道管理（CLI 模式下由 daemon 持有）

```ts
configs(): TunnelConfig[]                          // 声明式列表（configDir/tunnels.json）
saveConfigs(cfgs: TunnelConfig[]): void            // 持久化到 tunnels.json
add(cfg: TunnelConfig): void
remove(name: string): void
list(): TunnelInfo[]                               // {name,type,running,pid,url,lastOutput,error}
get(name: string): TunnelInfo | undefined
start(name: string): Promise<TunnelInfo>           // 解析工具 → spawn → 缓冲输出 → 解析 URL
stop(name: string): Promise<void>
stopAll(): Promise<void>
hydrate(): void                                    // 重启后从 state.json 恢复 URL
tcpSupport(): string[]                             // 支持裸 TCP 的隧道类型（供 UI 筛选）
```

隧道是纯透传——认证在本地网关执行，由 expose（`--auth`）或站点声明；隧道配置没有
`auth` 字段。

`TunnelConfig` 字段：`name`、`type`、`target`（本地端口，通常是网关端口）、
`domain`、`subdomain`、`server`（frpc 的 `host:port` / bore 目标）、`serverPort`、
`token`、`args[]`、`protocol`（`http`/`https`/`tcp`）、`host`/`user`/`port`（ssh/serveo）、
`remotePort`、`targetHost`（如仅监听 IPv6 的应用传 `::1`）、`vhostPort`（frps）、
`publicUrl`（自报发布地址）、`env`、`cmd` + `dangerous`（自定义命令隧道）、`sshGateway`、
`expiration`（devtunnel 有效期，如 `4h` / `2d`）。

## `st.login` —— 通用命令行登录

```ts
targets(): CliLoginTargetInfo[]              // 声明了 TUNNEL_LOGIN 规格的隧道类型
status(target: string): Promise<CliLoginStatus>      // {installed, loggedIn, user?, detail?, error?}
state(target: string): CliLoginState         // 某个 target 当前内存中的登录流程状态
start(target: string, opts?: {variant?: string}): Promise<CliLoginState>
cancel(target: string): Promise<CliLoginState>
logout(target: string): Promise<{ok: boolean; output?: string; error?: string}>
subscribe(cb: (ev: {type: "state" | "output" | "done"; target: string; state: CliLoginState}) => void): () => void
```

需要一次性命令行登录的隧道类型在 `TUNNEL_LOGIN` 中声明 `CliLoginSpec`
（隧道类型 → `{tool, loginArgs, variants?, statusArgs, logoutArgs}`）。通用
`CliLoginManager`（已导出）持有这些子进程：`start()` 启动声明的登录命令（或命名变体），
实时输出并解析 `verificationUrl` 与 `deviceCode`，结束后用状态探针校验，最终进入
`success` / `error` / `cancelled`。`status()` 不会触发工具下载。内置示例为
`TUNNEL_LOGIN.devtunnel`（变体 `github | microsoft`，`statusArgs: user show -j`，
`logoutArgs: user logout -j`）；后续接入其他服务商只需增加一项规格。

## `st.auth` —— 认证编排

```ts
providers(): string[]                              // ["portal","authelia","basic", …插件]
registerProvider(factory): void                    // 注入自定义 provider
userManagers(): string[]                           // 自建用户库的 provider 类型
users(provider?: string): Promise<{provider, users: AuthUser[]}[]>
addUser(name, password, {provider?, displayName?, site?}): Promise<string[]>
setUserPassword(name, password, provider?, site?): Promise<string[]>
removeUser(name, provider?, site?): Promise<string[]>
```

用户管理是 provider 能力（`UserManager` 接口）：`authelia` 写
`cacheDir/tmp/authelia/users_database.yml`（argon2）；`basic` 写
`cacheDir/tmp/basic/htpasswd`（APR1，nginx `auth_basic` 兼容）；`portal` 写
`cacheDir/tmp/portal/users.json`（scrypt）。`provider="all"`（默认）对每个支持用户管理
的 provider 各返回一条。

provider 的 base path 动态生成且可配置：
- portal → `/{type}-{adj}-{animal}`（如 `/portal-sneaky-capybara`，允许连字符）；
- authelia → `/{type}{8位字母数字}`（authelia `server.address` 只允许字母数字，不允许连字符）；
- oauth2-proxy → 固定 `/oauth2/*`；basic → 无；
- 覆盖：`service-tunnels.json` 的 `{basePath, basePathByProvider}` 或 CLI `--base-path`
  （CLI > 配置文件 > 随机名）。

portal 登录传输加密：每次登录页下发一次性 RSA-2048 密钥对（5 min TTL），
前端用 WebCrypto RSA-OAEP-SHA256 加密口令后提交——**口令明文永不离开浏览器**。
`keyId` 一次性，抓包重放直接 401；无 JS 客户端（curl/API）走明文 `password` 字段兼容路径。

portal 防暴力破解：按账号+IP 双维度滑动窗口（5 分钟内 5 次失败 → 封 15 分钟，
重复封禁 2×/4×）；持久化于 `cacheDir/tmp/portal/brute.json`；失败统一返回
普通 401（不泄露用户是否存在）；未知用户也执行等成本 scrypt（消除时序侧信道）。

portal TOTP 2FA：`auth totp enroll <name>` 返回 base32 secret + otpauth URL；
已绑定用户在口令通过后进入 6 位码第二步（±1 时间窗口）；TOTP 票据 5 min TTL
且与正式会话 cookie 签名用途隔离（不可复用）。

Provider 注册表与域名登记：

```ts
providers: {
  list(): AuthProviderInfo[];                    // {type, capabilities, running}
  register(factory: AuthProviderFactory): void;   // 插件注入（npm/本地 provider）
  unregister(type: string): void;
}
setDefault(type: string): Promise<void>;          // 全局默认 provider
defaultProvider(): string;                        // 当前可用的最高优先级 provider
providerOrder(): string[];                        // UI 推荐顺序（渲染时原样展示）
noneAllowed(): boolean;                           // 是否允许无认证公开

// 当前 provider 的动态域名登记
register(host: string, policy?: AuthPolicy): Promise<void>
unregister(host: string): Promise<void>
list(): Promise<{host: string; policy: string}[]>
```

用户、2FA、token（均按站点隔离，缺省 `default`）：

```ts
setDisplayName(name, displayName, provider?, site?): Promise<string[]>   // 口令/TOTP/生物模板不受影响
totpProviders(): string[]                                   // 支持 TOTP 管理的 provider
totpEnroll(name, provider?, site?, label?): Promise<{secret, otpauthUrl, label}>
totpDefaultLabel(name, provider?, site?): Promise<{label}>     // "<name>@<host>"
totpActivate(name, code, provider?, site?): Promise<{activated: boolean}>   // 首码激活待验证的 enrollment
totpStatus(name, provider?, site?): Promise<{enrolled, pending}>
totpDisable(name, provider?, site?): Promise<void>

biometricProviders(): string[]                                // portal（face/voice）
biometricStatus(name, provider?, site?): Promise<{face, facePending, voice, voicePending}>
biometricEnrollFace(name, samples: number[][], provider?, site?): Promise<{pending}>
biometricVerifyFace(name, vectors, provider?, site?): Promise<{matched, distance}>
biometricEnrollVoice(name, utterances: number[][], provider?, site?): Promise<{pending}>
biometricVerifyVoice(name, vectors, provider?, site?): Promise<{matched, similarity}>
biometricEnrollTicket(name, method: "face"|"voice", provider?, site?): Promise<{token, method, expiresInMs}>
biometricEnrollUrl(name, method, provider?, site?): Promise<{token, method, expiresInMs, url}>
biometricDisable(name, method, provider?, site?): Promise<void>

tokenManagers(): string[]
tokens(provider?, site?): Promise<{provider, tokens: AuthToken}[]>   // 列表不含秘密
createToken({description?, expiresAt?: number|null, provider?, site?}): Promise<{provider, token}[]>
                                                                     // 原始 token 只在创建时返回一次
revokeToken(id, provider?, site?): Promise<string[]>                 // 撤销 token
```

Auth-only 模式（给外部 nginx 用 `auth_request`）可用 `st.auth.server.start/stop/status`；
对应 CLI `authsetup`/`authonly`，见[CLI 参考](cli.zh-CN.md) 的 `authsetup` / `authonly` 两节。

```ts
// 一键公开
expose(port, opts?: {
  auth?: boolean | "auto" | string;      // 网关认证；缺省 false = 直连
  provider?: string;                     // 缺省 "portal"（auto）或显式 provider
  tunnelType?: string;                   // 缺省 "ngrok"
  tunnelName?: string;
  policy?: "one_factor" | "two_factor" | "deny";
  readyTimeoutMs?: number;               // 本地 app 端口就绪等待窗口（默认 5000ms；0 = 立即失败）
  nginxPort?: number;                    // 0 = 随机
  autheliaPort?: number;                 // 0 = 随机
  redisPort?: number;                    // 0 = 随机
  user?: {name, password};
  upstream?: UpstreamRequestOverride;    // 发往真实端口的 Host/header/路径定制
}): Promise<{url, tunnel, provider, gateway: {nginx, authelia, redis}}>
```

流程（design.md §4.7）：本地 app 端口就绪等待（`readyTimeoutMs`，瞬态错误窗口内重试，超时明确报错）
→ 端口归属校验 → provider 校验 → 需要会话存储时启 Redis → authelia 绿色启动（配置生成 /
argon2 / 校验 / spawn）→ **该 expose 专属隔离 nginx**（独立 loopback 端口、catch-all
`server_name _`、配置在隧道启动前一次定稿 — 无共享多域名网关，无 reload/restart）→ 隧道指向
该专属端口 → 等公网 URL → 仅做 provider 侧 `registerHost`（portal policy / authelia 动态登记，
不再动 nginx）。`gateway.nginx` 为该 expose 自己的 nginx 端口；authelia/redis 仍按 site 共享。

`upstream` 定制发往真实端口的请求（缺省 = 完整透传浏览器语义）：

```ts
upstream?: {
  host?: string;                          // Host 头（缺省 $host）
  headers?: Record<string, string|null>;   // 设置/覆盖；null = 删除
  rewrite?: { stripPrefix?, addPrefix?, pattern?, replacement? }; // $1..$9 捕获
  response?: { redirect?, cookiePath?, forwardedPrefix? };       // 默认全开
}
```

模板值支持 `$host`、`$http_host`、`$remote_addr`、`$scheme`。重写按 strip → add → 正则顺序
（query 保留）。能推导前缀映射时，代理同时修正上游 `Location`/`Refresh` 与 `Set-Cookie`
路径，并发送 `X-Forwarded-Prefix`（均可用 `response` 关闭）。

## `st.discovery`

```ts
discoverPorts(opts?: {rootPid?: number; force?: boolean}): Promise<ServicePortInfo[]>
isPortAllowed(port: number): Promise<boolean>
```

`ServicePortInfo = {port, pid, process, cmdline, addresses[]}`。框架辅助进程端口
已从结果中排除。

## `st.internal` —— 框架辅助端口

```ts
list(): Promise<InternalPort[]>          // [{role:"nginx"|"authelia"|"redis", pid, port, addresses[]}]
onRole(role, cb): () => void           // 辅助进程端口变化事件
```

框架自启的端口不进入 `discoverPorts()`；调用方可据此展示/健康检查，但不得把
它们当作用户服务来代理。

## nginx（每 expose 隔离）

已删除共享 `GatewayController` / `generateGatewayNginx`。每个 HTTP(S) expose 拥有独立的
`TunnelGateway`（一个 nginx 进程 + 独立 loopback 端口 + 独立配置/日志目录），随 expose 创建与销毁。
导出构件：`TunnelGateway`、`TunnelGatewayRegistry`、`generateTunnelNginx`、
`generateTunnelNginxMain`、`waitForLocalPort`、`detectProtocol`。没有运行期 reload/restart API。

## `st.expose` —— 一键公网公开

```ts
expose(opts: {port: number; tunnel?: string; auth?: boolean|"auto"|string;
              name?: string; domain?: string}): Promise<{url, host}>
stopExpose(port: number | string): Promise<void>
listExposes(): Promise<ExposeInfo[]>
```

## 事件

```ts
st.on("tunnel:start" | "tunnel:url" | "tunnel:stop" |
      "authelia:restart" | "auth:register", (e) => {});
```

## 纯函数导出

```ts
import {discoverPorts, isPortAllowed, stripBasePath, extractTunnelUrl,
        expandListeningAddresses, decodeIpv4, decodeIpv6,
        parseLsofAddress, parseNetstatAddress} from "service-tunnels";
```

- `discoverPorts(rootPid?)` — 无需实例直接扫描（不写缓存）。
- `stripBasePath(pathname, basePath)` — `/dev/foo → /foo`。
- `extractTunnelUrl(output)` — 已知隧道域名优先，否则首个非 localhost URL。
- `parseCliLoginPrompt(output, spec?)` / `parseCliLoginStatus(stdout, stderr, code)` — 通用
  登录提示/状态探针解析器；`TUNNEL_LOGIN` 导出声明式登录规格。
- 解码函数供测试/调试使用（宿主应用中已有对应单测可移植）。

## 错误与语义

- 端口不在发现允许列表：`Error("port not in discovery allow-list")`。
- 隧道已运行：`start` 幂等返回现状。
- 认证未配置而请求 `--auth`：尝试绿色拉起；失败时回滚（不残留进程）。
- 所有子进程登记于 `state.json` + 内存，`shutdown()` / 进程退出时全部清理。
