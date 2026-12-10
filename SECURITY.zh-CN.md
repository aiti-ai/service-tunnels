# 安全策略（Security Policy）

[English](SECURITY.md) | **简体中文**

`service-tunnels` 是安全敏感型工具：它**发现**并**暴露**本机端口到公网，
编排**认证门户**与**隧道进程**，处理用户凭据。本文件定义威胁模型、安全设计
（每项均对应代码实现）、已知风险、漏洞报告流程与审计计划。

> 状态说明：本项目尚未经过独立安全审计。公开推广前将按本文档 §5 完成审计计划。

---

## 1. 威胁模型（Threat Model）

本工具在三个边界上暴露攻击面，安全设计分别针对：

### 边界 A：本地代理（局域网可达）
- 攻击者：同一局域网/本机上的任意进程或用户
- 攻击面：内置反向代理（proxy，默认 4180 端口）、nginx 网关
- 关键防御：**发现缓存即白名单**（未发现的端口永不代理）、
  **D4 零转发**（未显式 enrollment 的虚拟主机一律 403）、后缀白名单

### 边界 B：隧道暴露（公网可达）
- 攻击者：公网任意用户（随机隧道域名可被扫描/猜解）
- 攻击面：隧道进程（ngrok/cloudflared/localtunnel/…）→ 本地网关
- 关键防御：**认证统一在本地端口侧**，隧道是纯透传通道；默认要求
  `--auth`；fail-closed 认证判定；目标仅限 127.0.0.1

### 边界 C：认证门户（凭据处理）
- 攻击者：公网用户尝试登录、凭据猜测、会话劫持
- 攻击面：portal 登录门户（forward-auth）、Authelia、会话 cookie
- 关键防御：scrypt 口令哈希、HMAC 签名会话、限流防爆破、2FA、
  凭据只落 0600 目录

### 边界 D：管理面板（`ui`，默认仅本机）
- 攻击者：本机任意进程、DNS rebinding 页面、以及面板被绑到回环之外时的任何可达者
- 攻击面：面板的 HTTP API——它能建用户、改密码、读 Bearer token、启停暴露
- 关键防御：**默认要求 forward-auth 会话**（内建 portal 以 auth-only 服务运行；未登录页面 302 到登录页，
  `/api/*` 返回 401 JSON，provider 不可达一律 fail closed）；Host 白名单在认证门**之前**执行；每个 POST
  另需会话级 CSRF token；Host 白名单与绑定地址（`--listen`，默认回环）是**互相独立的开关**

---

## 2. 安全设计（Security Posture）

以下每一项都是**代码实现**，不是文档声明。括号内为源码位置索引
（见 §6 附录）。

### 2.1 默认安全（Secure by Default）

| # | 设计 | 实现 |
|---|---|---|
| 1 | **D4 零转发**：proxy 默认不转发任何端口——虚拟主机必须显式 enrollment（`expose --mode proxy/both` 注册 binding），未 enroll 一律 403 | `src/proxy.ts` `resolveServiceHost` |
| 2 | **代理/隧道目标默认 loopback**（`127.0.0.1`；应用只绑 IPv6 时用 `::1`；embedder 可按 binding 覆盖），目标 authority 由 `proxyTarget` 锁定、路径无法改写；原始 Host 头会转发给应用 | `src/proxy.ts` `proxyTarget` |
| 3 | **发现缓存即白名单**（低层 transport `st.proxy.create`）：代理端口必须命中调用方进程树的发现缓存（5s TTL），远程攻击者无法拿它当跳板访问同机 Redis/MySQL 等未暴露服务。文档主推的 D4 transport（`st.proxy.start` + `expose`，以及 embedder API `st.proxy.enroll`）改由**显式 enrollment** 把关：enroll 是进程内可信 embedder 的动作（容器经 root 的 `docker-proxy` 发布端口，监听进程归属校验不能拿来卡它），未 enroll 一律 403 | `src/discovery.ts` `src/proxy-manager.ts` |
| 4 | **公网暴露默认要求认证**：`expose --auth auto` 默认开启（provider 按平台选 authelia/portal） | `src/expose.ts` |
| 5 | **fail-closed 认证判定**：forward-auth probe 超时（3s）/连接失败/异常状态码一律 deny，绝不放行 | `src/proxy.ts` `checkForwardAuthReq`。同一规则覆盖 host alias（「sts 只做认证」模式）：目标 binding **没有认证后端**（`--auth none` 暴露）时直接 403，而不是变成匿名开放代理；管理面板收到畸形 `Origin` 时拒绝而不是抛异常 | `src/proxy.ts` `checkForwardAuthReq` `resolveServiceHost`；`src/ui.ts` |

### 2.2 输入与注入防护

| # | 设计 | 实现 |
|---|---|---|
| 6 | **SSRF 防护**：代理目标 URL 构造显式锁定 `http://127.0.0.1:<port>` 权威部分，路径原样拼接——`//evil.com`、`//127.0.0.1:9999` 等 authority 覆盖攻击无效 | `src/proxy.ts` `proxyTarget` |
| 7 | **DNS rebinding 防护**：虚拟主机后缀正则即主机白名单——`.st.localhost` 仅回环；远程后缀必须显式配置 | `src/proxy.ts` `serviceHostRegex` |
| 8 | **Prototype pollution 防护**：schema 驱动参数展开时拒绝 `__proto__`/`constructor`/`prototype` 键 | `src/expose.ts` `unflattenParams` |
| 9 | **端口合法性**：虚拟主机端口 2-5 位、10–65535 有效范围校验 | `src/proxy.ts` `parseServiceHost` |
| 10 | **隧道参数输入验证**：所有用户输入在 `TunnelManager.start()`（库边界）与 daemon RPC `tunnel.add`/`expose`（IPC 边界）双入口 fail-closed 校验——ssh host/user 拒绝 `-` 开头（**选项注入 → 本机 RCE**）、token/server/domain 拒绝控制字符（**frpc INI 注入**）、隧道名拒绝路径分隔符（**路径穿越**）、端口 1–65535（expose 辅助端口 0=自动放行）、args/env 空字节拒绝、baseDomain 过 host[:port] 正则；内置隧道全部 `spawn` 无 shell，token 只经 env/单 argv 传递，shell 注入不可能成立；自定义命令隧道（`SERVICE_TUNNELS_TUNNEL_COMMAND_*`，env 注册即 opt-in）的**模板参数（插值进 shell 命令）做全字段控制字符扫描** + **POSIX 单引号转义**（`resolveCustomCommand`：占位符值 `'`→`'\''`，只作字面量——`;`/`|`/`$`/反引号/空格等元字符全部惰性化，无法改写命令结构） | `src/validation.ts` `src/tunnels-custom.ts` |
| 11 | **`command` 类型显式 opt-in**：唯一 `shell: true` 的隧道类型标记 `dangerous`，经 daemon RPC 必须显式 `dangerous: true`（CLI/UI 均先向用户确认） | `src/daemon-server.ts` `tunnel.add` |
| 12 | **管理面板加固**：面板**默认要求 forward-auth 会话**——内建 portal 以 auth-only 服务运行，每个请求都过它的 authz 探针；未登录页面 302 到 `<basePath>/login?next=…`，`/api/*` 返回 401 JSON（fetch 永远拿不到登录页 HTML），provider 自有路径（登录/2FA/登出）原样转发给它；provider 不可达或策略拒绝一律 **fail closed**（403/503，绝不放行成开放面板）；非 portal 的 `--auth` 直接拒绝而不是静默开放。叠加之上：对所有方法（含 GET）做 Host 白名单（DNS rebinding 无法读取 `/api/config`），且**先于认证门**执行（陌生 Host 进不到登录流程）；所有 POST 另要求同源 Origin + 随机 CSRF token（`timingSafeEqual`）；不设置任何 CORS 放行头，JSON body 上限 1MB。Host 白名单与绑定地址是**独立开关**（`--listen`，默认 `127.0.0.1`），放行外部 Host（反代/隧道转发到回环）不会顺带扩大监听面；`--auth none` 是显式退出 | `src/ui.ts` `src/proxy.ts` `checkForwardAuthReq` |
| 13 | **Windows IPC 鉴权**：TCP IPC 要求每实例随机 secret 请求头（存 0600 state.json）；POSIX unix socket 0600 | `src/daemon-server.ts` `src/daemon.ts` |
| 14 | **auth provider 参数验证**（与隧道同类的配置文件注入面）：用户名统一字符集门（`validateUserName`，YAML 键 / htpasswd 行 / totp 导出文件名的根修复，authelia/basic/portal 的 UserManager + daemon IPC 双入口）；oauth2-proxy OIDC 参数（issuerUrl 必须 http(s) URL、clientId/secret 拒控制字符）写入 TOML 前**转义**（TOML 注入同 frpc INI 类）；authelia users_database.yml 值 YAML 转义；`autheliaReloadCmd`（shell 命令）禁止经 IPC 传入（仅库/配置） | `src/validation.ts` `src/providers/oauth2-proxy.ts` `src/authelia.ts` `src/providers/basic.ts` `src/providers/portal.ts` `src/daemon-server.ts` |

### 2.3 凭据与会话（认证门户）

| # | 设计 | 实现 |
|---|---|---|
| 15 | **口令哈希**：scrypt（`node:crypto`，随机 16B salt，64B key） | `src/providers/portal.ts` |
| 16 | **会话 cookie**：base64url(expiry.name) + HMAC-SHA256 签名，`timingSafeEqual` 验证，HttpOnly + SameSite=Strict | `src/providers/portal.ts` |
| 17 | **登录防爆破**：按账号滑动窗口（5 次/5 分钟 → 封 15 分钟，指数升级）+ 持久化；仅在客户端 IP 可归因（`trustProxy`）时叠加 IP 维度——无法归因的 loopback 对端绝不按 IP 计数（否则会全站锁死）。登录/2FA/enroll 请求体内置 64KB 上限 | `src/providers/portal.ts` |
| 18 | **传输加密**：登录密码 RSA-OAEP 前端加密，明文不出浏览器 | `src/providers/portal.ts` |
| 19 | **2FA**：TOTP（RFC 6238）可选启用，pending 激活机制防止 API 静默替换用户 2FA | `src/providers/portal.ts` |
| 20 | **记住我（可信设备）**：勾选后会话 TTL 365d（可配）；2FA 复验周期 = TTL/7（最小 1 天）——过期免密码直跳 2FA 步骤页；1FA 弱会话不延长 | `src/providers/portal.ts` |
| 21 | **人脸 2FA（P1）**：客户端提取 128-d 向量（原始画面不出设备）；**混合加密**上传（一次性 AES-256-GCM 载荷 + RSA-OAEP 包裹密钥）；挑战 nonce 单次消费；眨眼断言（客户端证据，v1 残余风险见 §3.7）；锁定更严（3 次/15min）；模板 pending 首验门 + 与用户删除联动；资产 SHA-256 校验、静态路由白名单 | `src/providers/portal.ts` |
| 22 | **语音 2FA（P2）**：浏览器 MFCC 78-d 提取（纯 JS，零依赖）；随机数字挑战 + nonce 单次消费；注册质量门（样本两两余弦 ≥ 0.85）；与 face 同严锁定；**两条注册路径**：管理 HMAC 票（单次使用，10min）与登录时自助（仅零方法账户——已有方法者须先过既有因子） | `src/providers/portal.ts` |
| 23 | **服务绑定**：portal/authelia/redis/nginx 全部只绑定 127.0.0.1 | `src/providers/portal.ts` 等 |
| 24 | **凭据目录加固**：config/cache 目录 0600（递归 harden），密钥只在 configDir；state.json 0600，仅 Windows TCP IPC 需要写入每实例临时 secret | `src/config.ts` `hardenDir`；`src/state.ts` |

### 2.4 进程与配置完整性

| # | 设计 | 实现 |
|---|---|---|
| 25 | **配置写前预校验**：nginx 配置 `nginx -t` 校验失败抛错回滚 | `src/gateway.ts` |
| 26 | **动态配置校验**：Authelia `config validate` 通过才重启 | `src/authelia.ts` |
| 27 | **辅助进程隔离**：框架进程带 `SERVICE_TUNNELS_ROLE` 标记 + 内部端口注册表，双保险——发现结果与用户服务互不混同 | `src/discovery.ts` `src/internal.ts` |
| 28 | **孤儿进程清理**：guardian 守护进程在宿主崩溃/SIGKILL 时清理全部辅助进程与隧道 | `src/guardian.ts` `src/cleanup.ts` |
| 29 | **原子下载**：工具二进制下载后原子 rename，防止半成品文件被当作可用工具执行 | `src/tools.ts` `downloadTo` |

### 2.5 端口归属（Port Ownership）

| # | 设计 | 实现 |
|---|---|---|
| 30 | **隧道目标端口归属校验**（`expose` 边界：proxy/both/portmap/ipv6）：`verifyPortOwner` 确认端口监听进程属于当前用户（UID/用户名比对），他人端口需 `--force` 显式放行。`st.proxy.enroll()`/`addBinding()` 是显式 embedder API，按设计跳过该校验（见 #3） | `src/discovery.ts` `verifyPortOwner` |

---

## 3. 已知风险声明（Known Risks）

以下风险**必须**如实告知用户，不可回避：

### 3.1 第三方二进制误报
- **frpc**：长期被 Kaspersky/360 等安全软件标记为 `HackTool/RiskWare`
  （VirusTotal 检出率高）——这是 **frp 项目自身被恶意软件滥用的结果**，
  与本包无关。`expose` 使用 frpc 前会打印风险提示。用户需自行加白名单或
  换用 ngrok/cloudflared。
- **ngrok**：正规签名，低-中风险；**cloudflared / authelia / nginx**：低风险。
- **未签名 exe**（如 frpc）在 Windows 触发 SmartScreen"未识别的应用"提示。

### 3.2 行为检测（Behavioral Detection）
任何"公网暴露 + 反向隧道"行为都可能被 Windows Defender 网络保护 / 企业
EDR / 网关反隧道策略拦截——这与程序名无关，是用户显式行为的预期成本。
本文档不提供绕过企业策略的方法。

### 3.3 二进制供应链（Supply Chain）
- 工具二进制从**官方源**下载（GitHub Releases / equinox / npm registry），
  失败自动回退中国镜像（Gitee/ghproxy/npmmirror）；
- 下载后运行 `--version` 做基本完整性校验；
- **⚠️ 已知缺口**：design.md §8.1 声称的 `checksums.sha256` 校验**尚未实现**。
  目前无发布者签名与哈希固定验证。这是公开发布前的高优先级待办项
  （见 §5）。

### 3.4 自托管基础设施
- bore / ssh / frpc 隧道依赖**用户自建服务器**，其安全性（鉴权、端口暴露、
  服务加固）由用户负责——本包不托管任何公共端点；
- `ssh -R` 使用 `BatchMode=yes` + `StrictHostKeyChecking=accept-new`：
  首次连接自动接受主机密钥（面向自建/测试服务器），生产环境请自行评估。

### 3.5 管理凭据
- 初始管理员密码随机生成并**只打印一次**（portal 引导），未持久化到磁盘；
  丢失需重置。

### 3.6 审计状态
- **本项目尚未经过独立安全审计**。在审计完成前，请勿在不可信多租户环境
  中部署。

### 3.7 生物识别 2FA（人脸/语音，P1/P2）的已知边界
- **生物特征不是秘密**：模板泄露的补救是重新注册（re-enroll），不是改密
  码。模板只存特征向量（templates.json，0600），永不存原始画面/录音。
- **活体断言是客户端证据（v1）**：眨眼检测在浏览器侧完成、服务端仅信任
  payload 标记——持有受害者向量的定向攻击者可伪造（与消费级"照片解锁"
  同级威胁）。缓解：更严锁定（3 次/15min，指数升级）+ 审计 + 生物识别定
  位为便利备胎（TOTP 仍是强选项）。服务端可复核活体（服务端识别模式）
  列为后续加固（docs/biometric-2fa-design.md §11）。
- **语音不校验读出内容（v1）**：随机数字挑战不防"持有受害者任意语音
  录音"的定向重放（无 ASR）；仅防顺手拿固定短语录音。缓解同上（锁定/
  审计/便利定位）；vosk-browser 内容校验列为后续加固。
- **登录时自助注册的边界**：仅对零方法账户开放（密码 + 现场采集即注册
  成功）——密码窃贼可借此自助加因子。接受该窗口（否则零方法账户在
  two_factor host 完全无法登录）；已有方法者必须先过既有因子。
- **误纳（FAR）**：face 默认 0.6（dlib/face-api 官方推荐）、voice 默认 0.90
  余弦；失败即锁定，误纳暴露窗口受锁定制约。
- **记住我长会话**：365d 会话被盗 → 更长利用窗口；HttpOnly + SameSite=
  Strict + https 下 Secure；会话撤销列表列为后续加固。

---

### 3.8 凭据处理窗口（本机）

- **authelia 改密走上游 CLI**（`authelia crypto hash generate argon2 --password <pw>`）：明文是 argv 元素，同用户进程在哈希调用瞬间扫 `/proc/<pid>/cmdline` 可见（毫秒级；Linux 上其他用户不可见）。上游 CLI 无 stdin 通道；生成的哈希本身不进日志。
- **本地 provider 拒绝口令中的控制字符**（`validatePassword`）：换行会让 `openssl passwd -stdin` 只哈希第一行并把多余哈希行写进 htpasswd——实际存下的可能是与调用方不同的口令。
- htpasswd / users_database.yml / tokens.json / frpc ini 均在 0700 配置/缓存树内以 0600 写入；frpc 隧道 ini 携带 frp token，现已显式 0600。

## 4. 漏洞报告流程（Reporting）

我们认真对待安全问题。请**不要**通过公开 issue 报告安全漏洞。

### 报告渠道
1. **GitHub Private Security Advisory**（公开仓库启用后首选）：
   `https://github.com/<org>/service-tunnels/security/advisories`
2. 备用：项目维护者邮箱（公开发布时在此补充）

### 报告内容
请包含：受影响的版本范围、漏洞描述、复现步骤（含最小配置）、影响评估、
可能的缓解措施。公开密钥基础设施（PGP）将在审计完成后提供。

### 响应承诺
| 阶段 | 时限 |
|---|---|
| 确认收到 | 72 小时内 |
| 漏洞评估（影响/严重性） | 7 天内 |
| 修复版本发布（严重漏洞） | 14 天内 |
| 公开披露（修复发布后） | 合理披露期（默认 90 天协调披露） |

严重性分级遵循 [CVSS v3.1](https://www.first.org/cvss/)。

---

## 5. 审计与合规计划（Roadmap）

| # | 事项 | 状态 |
|---|---|---|
| 1 | 发布前自查：凭据路径、日志脱敏、`--force` 审计 | 进行中 |
| 2 | **二进制 checksums.sha256 校验实现**（补齐 §3.3 缺口） | **待办（高优先）** |
| 3 | 公开发布后 1-2 个月内独立安全审计（社区/商业） | 计划 |
| 4 | 审计报告公开 + SECURITY.md 状态更新 | 计划 |
| 5 | PGP 公钥 + 联系邮箱公开 | 审计后 |

---

## 6. 附录：安全实现位置索引

| 安全点 | 源码位置 |
|---|---|
| D4 零转发 / fail-closed 认证 / SSRF / 后缀白名单 | `src/proxy.ts` |
| 发现白名单 / 端口归属校验 / 角色排除 | `src/discovery.ts` |
| 凭据目录 0600 | `src/config.ts`（`hardenDir`） |
| state.json 无 secret | `src/state.ts` |
| nginx -t 预校验 | `src/gateway.ts` |
| authelia config validate | `src/authelia.ts` |
| portal 口令/会话/限流/2FA/RSA-OAEP | `src/providers/portal.ts` |
| 生物识别 2FA：混合加密 / nonce 单次消费 / 锁定 / 注册票 / 资产白名单 | `src/providers/portal.ts` |
| prototype pollution 防护 | `src/expose.ts` |
| 孤儿进程清理 | `src/guardian.ts` `src/cleanup.ts` |
| 工具下载原子性 | `src/tools.ts` |
| 隧道参数验证（ssh 选项注入 / frpc INI 注入 / 名称路径穿越 / 端口范围） | `src/validation.ts` |
| `command` 显式 opt-in（daemon RPC dangerous 门） | `src/daemon-server.ts` `tunnel.add` |
| UI CSRF（同源 + token） | `src/ui.ts` |
| Windows IPC secret 鉴权 | `src/daemon-server.ts` `src/daemon.ts` |
| auth 用户名门（YAML 键 / htpasswd 行 / 文件名根修复） | `src/validation.ts` `validateUserName`；`src/providers/{basic,portal,authelia}.ts`；`src/daemon-server.ts` |
| oauth2-proxy TOML 注入（OIDC 参数校验 + 转义） | `src/providers/oauth2-proxy.ts` `src/validation.ts` |
| authelia users_database.yml YAML 转义 | `src/authelia.ts` `serializeUsers` |
| autheliaReloadCmd 禁止经 IPC 传入 | `src/daemon-server.ts` `expose` |
