---
title: 每个 Tunnel 独立 nginx 网关整改方案
tags: [方案, 方案/已实施, nginx, tunnel, 隔离]
created: 2026-12-25
updated: 2026-12-25
---

# 每个 Tunnel 独立 nginx 网关整改方案

## 状态

- 状态：已实施
- 已确认决策：
  1. 公网 host 未知时使用 catch-all `server_name _` + 相对 Location 跳转（`absolute_redirect off`），不按 tunnel 类型预判公网 scheme。
  2. 本轮直接删除旧 `GatewayController` / `generateGatewayNginx` 公共导出（内部不再保留共享 gateway）。
  3. 本地 app 端口未就绪时增加**可配置等待窗口**（重试连接，容错重启/重连）；等待超时才报错。运行期间 app 重启不影响 tunnel：nginx 不停，tunnel 与 nginx 的本地连接保持存活，仅对应请求得到 5xx，app 恢复后自动恢复服务。
  4. 整改后若「隔离 nginx + 超时配置」经真实 localtunnel 实测不再触发 localtunnel 2.0.2 的本地 leg 死亡问题，则移除现有未提交的 localtunnel patch（保留其中 Windows `.cmd` 缓存探测修复 `src/tools.ts` 的 `downloadedPath` 改动）。
  5. `ProxyManager` 的 basic/token 共享 gateway 注册确认冗余后移除，`mode=proxy` 保持纯 Node。

## 一、目标

1. 每个 expose（HTTP/HTTPS tunnel）独占一个 nginx 进程、一个 loopback 端口、一份配置目录与日志目录：`1 expose = 1 tunnel = 1 nginx`。
2. 彻底移除 expose 路径上的共享 gateway 以及 `registerHost` / `unregisterHost` / `reload` / `#restart`。nginx 配置在 tunnel 启动前一次性生成完毕，运行期间不再改配置。
3. 严格启动顺序：本地 app 端口就绪 → auth provider 就绪 → 专属 nginx 配置写好并启动就绪 → 启动 tunnel → 解析 URL 后只做 provider 侧 host 登记与状态记录（不再碰 nginx）。
4. 生命周期干净：expose stop / tunnel stop / stopAll / shutdown / 失败回滚都同步停掉并清理对应 nginx；daemon/guardian 不残留进程与目录。
5. 非目标：auth provider（portal/authelia）与 Redis 仍按 site 共享；raw TCP / ssh-gateway tunnel 保持纯传输（无 nginx），但同样在启动前做本地端口就绪等待。

## 二、现状问题（核查依据）

- `daemon-server.ts` / `index.ts` 每个 owner 只建一个共享 `GatewayController`（随机 loopback 端口），所有 expose 共用一个 nginx，按 Host 路由；每次 host 增删都要改 nginx 配置。
- `registerHost` / `unregisterHost` 通过 `#restart()` 硬杀（SIGTERM/kill）并重新 spawn nginx；expose 流程是先起 tunnel、拿到 URL 后再 `registerHost`，硬重启会打断刚建立的 tunnel 本地 leg（localtunnel 2.0.2 在此错误下会静默丢槽、URL 假活）。
- `detectProtocol()` 把「端口未监听」误判为 raw `tcp`，可能在 app 未就绪时就启动 tunnel，甚至绕过 HTTP 认证网关。
- 单例假设散落多处：`internal` 按 role 单值登记、guardian stale 清理按 `^nginx-<pid>$`、日志按 `<host>.access.log` 查找、测试 `expose-shared` / `fail-clean` 断言共享单例。
- `ProxyManager` 的 basic/token 验证已在 `gateBackend` 进程内完成，nginx 注册是冗余依赖。

## 三、设计

### 1. 新增单目标网关 `TunnelGateway`

- 实例目录：`<cacheDir>/tmp/nginx-<parentPid>/<instanceKey>/`（`instanceKey` 由 expose/tunnel 名安全化 + 短哈希生成；同父进程多实例互不覆盖，只清理自己的子目录）。
- 单份 `nginx.conf`（+ 单 host include 文件），无 `conf.d` 多 host 路由、无 `#hosts` map、无共享 444 default server（端口专属，只有对应 tunnel 会访问）。
- 日志固定 `<root>/logs/access.log`、`<root>/logs/error.log`；expose 记录保存日志路径供 UI 读取。
- 配置一次生成、启动前定稿：
  - `listen 127.0.0.1:<dedicatedPort>;`
  - `server_name _;`（catch-all；public host 不作为配置输入）
  - `absolute_redirect off;`，auth 失败跳转使用相对 Location（剥离 provider `loginRedirect` 中的 `${scheme}://$http_host` 前缀；自定义 plugin 的外链跳转保持原样）
  - 复用现有 auth / auth_request / portal / authelia / oauth2-proxy / token / bypassPaths / inject / loginInfoButton / upstream override 生成逻辑
  - injection / fab 的内部 URI、nginx 变量名使用 `instanceKey` 派生值（不再嵌 public host）
- tunnel 长连接超时配置（写进专属 nginx 配置）：
  - `client_header_timeout 7d;`：不让「已连接但尚未发请求头」的本地 leg 被 60s 超时关闭（localtunnel 会预连本地 leg）。⚠️ 实测 nginx 1.26.3 中 `client_header_timeout 0` 会被当作立即超时（连接建立即被关闭），因此用长超时值而非 0。
  - localtunnel 类型 `keepalive_timeout 0;`：每条响应 `Connection: close`，让 localtunnel 服务端的 `TunnelAgent` 干净地换新 agent socket，避免复用已关闭的本地 leg；其他 tunnel 使用长 keepalive 超时/默认值，避免空闲连接被关。
- 接口：
  - `start(spec)`：写配置 → `nginx -t` → spawn → TCP 探活监听就绪；失败清理并抛错。
  - `stop()`：SIGTERM → 等退出 → SIGKILL 兜底 → 注销 pid/internal → 删除实例目录。
  - 元数据：`port`、`accessLog`、`errorLog`、`rootDir`。
  - 不提供 reload / registerHost / unregisterHost。

### 2. `exposeTunnel` 启动顺序重排

1. 参数校验、端口归属检查、解析 `targetHost`。
2. **本地端口就绪等待**（新增可配置等待窗口）：
   - `ExposeOptions.readyTimeoutMs`（可配置；默认值如 5000ms；`0` = fail-fast），对 TCP 连接失败/重置等瞬态错误在窗口内重试；等待结束仍未就绪则返回明确错误，不启动 provider/nginx/tunnel。
   - 显式 `opts.protocol` 同样先等待 TCP 就绪。
3. auth provider `prepare()` / `start()` / `validate()`（共享 provider 保持现状），确定 authMode/authPort/basePath/htpasswd/upstream/inject 等全部 nginx 输入。
4. 创建并启动本 expose 专属 `TunnelGateway`，等待监听就绪。
5. `ctx.tunnels.start(name)`，target = 本 expose 的专属网关端口；等待公网 URL。
6. URL 解析 + public host 安全校验 → 仅调用 `provider.registerHost(publicHost, policy)`（portal/authelia 自己的 host 策略/配置，不涉及 nginx）→ 记录 expose 状态（nginx 端口/日志路径）。
7. 任一步失败：停 tunnel → 回滚 provider → 停 nginx 并删实例目录。
8. 删除 auth-none 分支中「nginx 重启窗口导致 tunnel 死掉 → 重新 start tunnel 并 registerHost」的补丁逻辑。
9. 同名重新 expose：先停旧 tunnel 和旧实例 nginx，再走新流程。
10. `mode=both`：proxy 部分仍走 Node `ProxyManager`，tunnel 部分走上述隔离流程。
11. raw TCP / ssh-gateway 分支：无 nginx；完成本地端口就绪等待 / ssh gateway 就绪后再启动 tunnel。
12. 运行期容错：nginx 常驻；app 重启/瞬时错误期间 nginx 返回 5xx，tunnel 与 nginx 的本地连接保持存活；app 恢复后 nginx 自动继续转发，无需重启 nginx/tunnel。

### 3. 生命周期与注册

- 每 owner 新增 `TunnelGatewayRegistry`（`Map<expose/tunnel name, TunnelGateway>`）：create / stop / stopAll / logPaths。
- 停止路径统一清理：`expose.stop`、`tunnel.stop`、`expose.stopAll`、`tunnel.stopAll`、library/daemon shutdown、失败回滚、同名重 expose。
- tunnel 意外退出但 expose 记录仍在时：专属 nginx 暂时保留（便于 `tunnel.start` 用同一端口恢复），最终 stop 时清理。
- `internal` 注册：每实例登记独立 role（如 `nginx:<instanceKey>`，info.process 仍为 `"nginx"`），避免 discovery 把框架 nginx 端口当用户服务；`internal.list()` 每 expose 一项。
- guardian / cleanup：根目录保持 `<cacheDir>/tmp/nginx-<pid>/`，实例作为子目录；既有按 `nginx-<pid>` 路径清理与 7 天 stale sweep 继续有效，并补多实例目录清理测试。
- 日志与 UI：`expose.list` / `st.exposes()` 返回实例的 `access.log` / `error.log` 绝对路径，不再按 host 扫 `nginx-*`。

### 4. 共享 gateway 清理

- `createServiceTunnels` / `daemon-server` 删除共享 `GatewayController` 单例与 `ctx.gateway`；`expose.ts` 不再调用 `registerHost` / `unregisterHost`。
- `ProxyManager` 去掉共享 gateway 依赖：basic/token 直接用进程内 `htpasswdFile` / `tokenFile` 校验标志，不再启动共享 nginx。
- 删除 `GatewayController` / `generateGatewayNginx` / `GatewayConfig`（多 host 共享）导出与实现；`generateHostNginx` 改为隔离单目标生成器（或 `generateTunnelNginx`），`GatewayHost` 类型收敛为单目标配置。

## 四、改动点清单

| 文件 | 改动 |
|---|---|
| `src/gateway.ts` | 新增 `TunnelGateway` + `TunnelGatewayRegistry` + 隔离配置生成器；删除 `GatewayController` / `generateGatewayNginx`；新增本地端口等待/探测辅助；隔离超时配置 |
| `src/expose.ts` | 重排启动顺序、端口就绪等待、专属 nginx 先起后起 tunnel、失败回滚、去掉 restart 补丁、更新 ExposeContext / ExposeResult |
| `src/index.ts` | 去掉共享 gateway 单例；接入 gateway registry；stop/stopAll/shutdown 清理；日志路径改从实例记录取；`exposes()` 更新；导出新类 |
| `src/daemon-server.ts` | 去掉共享 gateway 单例；`expose.stop` / `tunnel.stop` / `expose.stopAll` / `tunnel.stopAll` 联动停 nginx；`expose.list` 日志路径；持久化字段；移除过时注释 |
| `src/proxy-manager.ts` / `src/proxy.ts` | 移除共享 gateway 依赖，basic/token 用进程内校验标志 |
| `src/guardian.ts` / `src/cleanup.ts` | 复核/更新多实例目录清理（保持 `nginx-<pid>` 归属匹配） |
| `src/ui-api.ts` / `src/ui/client/*` | 日志路径与列表适配（如需） |
| `src/tools.ts` / `test/tools.test.mjs` | 视实测结果移除 localtunnel 本地 leg 补丁，保留 Windows `.cmd` 缓存探测修复 |
| `docs/*` / `README*` | 更新架构、API、CLI 文档；删除共享 gateway / reload 描述 |
| `test/*.mjs` | 新增隔离/顺序/清理测试；更新 `expose-shared`、`fail-clean`、`expose-default`、`auth`、`gateway-portal`、`oauth2-gateway`、`inject`、`hardening`、`plugins`、`user-fab` 等 |

## 五、影响面

- 每 HTTP(S) expose 独立 nginx 进程（master + worker）；`ExposeResult.gateway.nginx` 为每 expose 各自端口；`internal.list()` 出现多个 nginx 条目。
- 同名 expose 重启/停止会销毁并重建自己的 nginx；共享 gateway 端口不再存在。
- 资源：M 个 expose 最多 M 个 nginx（2M 进程），仅 HTTP/HTTPS tunnel expose 创建，停止即回收。
- 安全边界：专属 nginx 只监听 `127.0.0.1:<random>`，catch-all 仅对该专属端口生效；public host 解析后仍校验才交给 provider 注册。
- 兼容性：本轮删除 `GatewayController` / `generateGatewayNginx` 公共导出（breaking）；`ExposeResult.gateway` 字段形状不变；`internal.list` 多实例、日志绝对路径、测试断言会变化。

## 六、风险与缓解

1. 公网 host 未知前生成配置：catch-all + `absolute_redirect off` + 相对登录跳转；host 相关行为走 `$http_host` / `$host` 运行时变量；自定义 plugin 外链跳转不改写；单测覆盖 302 相对路径。
2. 本地端口等待：TCP 连接为准、HTTP/HTTPS 分类只选协议；等待窗口内重试瞬态错误；IPv6 loopback `targetHost` 兼容；超时返回清晰错误且不留下任何进程。
3. 多实例注册/清理：`internal` 使用独立 role、guardian/cleanup 目录规则与测试覆盖；stopAll 后本 cache 目录 0 nginx 进程、0 残留实例目录。
4. provider host 登记窗口：tunnel 启动后到 `provider.registerHost` 极短窗口（现状相同）；authelia 默认 deny，portal 未登记仍要求会话校验（实施时验证 fail-closed），并立即登记。
5. Windows nginx：保留 `taskkill /T` 清理与路径 slash 处理；Linux 做完整实测，Windows 分支适配并标注测试覆盖限制。
6. 测试/文档大改：移除所有「共享单例」预期，避免旧断言残留。

## 七、验证计划

- `npm run typecheck`
- 现有 `test/*.mjs` 全量（更新后）+ 新增用例：
  - 配置生成：`server_name _`、无 host 依赖、超时指令、相对跳转、inject/fab 内部 URI 安全
  - 顺序：fake tunnel 校验启动时 app 端口已监听 + nginx 已 ready；端口未监听时在等待窗口内重试，超时才报错且不留下进程/目录；等待窗口内 app 启动后成功
  - 隔离：两个 expose → 两个不同 nginx 端口/目录/master 进程；停一个不影响另一个；同端口重 expose 先销毁旧 nginx
  - 无 reload/restart：expose 前后 nginx master PID 不变；tunnel 启动后再无 registerHost 调用
  - 清理：stop/stopAll/失败回滚/daemon shutdown 后 nginx 进程与目录清零
  - provider：URL 解析后调用 `provider.registerHost`，失败回滚 nginx + tunnel
- 真实链路冒烟：真实 localtunnel expose 空闲 >60s 后再请求仍正常；再 expose 第二个端口不干扰第一个 tunnel；确认 patch 是否已不需要

## 八、执行进度

- [x] 1. 落盘方案文档（评审中）
- [x] 2. `TunnelGateway` + 隔离配置/超时生成 + 单测
- [x] 3. 本地端口就绪等待 + expose 启动顺序重排 + 失败回滚
- [x] 4. daemon/library 生命周期、停止清理、日志、internal/guardian 适配
- [x] 5. 去除共享 gateway / ProxyManager 依赖 + 删除旧导出 + 文档更新
- [x] 6. 全量测试 + 真实链路冒烟 + 总结，状态 tag 改为 `方案/已实施`

## 九、实施记录与总结

### 改动清单（实施后）

- `src/gateway.ts`：删除共享 `GatewayController` / `generateGatewayNginx` / `GatewayConfig` /
  `loopbackAliasOwner`；新增 `TunnelGateway`（单目标 nginx：唯一实例目录
  `cacheDir/tmp/nginx-<ownerPid>/<instanceKey>/`、catch-all `server_name _`、
  `absolute_redirect off`、`client_header_timeout 7d`、localtunnel `keepalive_timeout 0` /
  其他 `24h`、无 reload/registerHost）、`TunnelGatewayRegistry`、`generateTunnelNginx`、
  `generateTunnelNginxMain`、`sanitizePublicHost`、`gatewayInstanceKey`、`waitForLocalPort`。
- `src/expose.ts`：`ExposeOptions.readyTimeoutMs`（默认 5000ms，瞬态错误窗口内重试）；启动顺序改为
  本地端口就绪等待 → 端口归属校验 → provider 准备 → 专属 nginx 生成并监听就绪 → tunnel 启动
  （target=专属端口）→ URL 校验后仅 provider 注册；去除 `registerHost` 与 nginx 重启后的 re-arm
  补丁；失败回滚停 tunnel/nginx；`ExposeContext.gateway` 换成 `gateways: TunnelGatewayRegistry`
  （直接调用方回退到绑定 TunnelManager 的 registry）；结果 `gateway.nginx` 为每 expose 独立端口。
- `src/index.ts` / `src/daemon-server.ts`：删除共享 `GatewayController` 单例，改为每 owner 一个
  `TunnelGatewayRegistry`；`expose.stop` / `tunnel.stop` / `expose.stopAll` / `tunnel.stopAll` /
  shutdown 联动 `gateways.stop/stopAll`；expose 记录持久化 `accessLog`/`errorLog`（实时 registry 优先）；
  expose RPC 边界校验 `readyTimeoutMs`。
- `src/proxy-manager.ts` / `src/proxy.ts`：`ProxyManager` 不再接收/启动 nginx gateway；basic/token
  直接以 `basicAuth`/`tokenFile` 在决策层进程内验证（`mode=proxy` 纯 Node）。
- `src/internal.ts` 无 API 变更：每实例以 `nginx:<instanceKey>` 独立 role 登记（`process:"nginx"`）。
- `src/state.ts`：`ExposeRuntimeState` 增加可选 `accessLog`/`errorLog`。
- `src/cli.ts`：`expose`/`run` 增加 `--ready-timeout <ms>`。
- `src/tools.ts` / `test/tools.test.mjs`：真实 localtunnel 实测通过后移除 localtunnel 本地 leg
  补丁（`patchLocaltunnelClient` / 相关测试），保留 Windows `.cmd` 缓存探测修复（`downloadedPath`）；
  下载源改为逐源下载+extract/verify 校验后再接受，避免损坏镜像污染合并输出。
- `test/authonly.test.mjs`：constant-time timing 测试在每个样本前清空 brute.json 并预热，避免 5 次失败后的 429 短路污染计时。
- 测试：新增 `test/tunnel-nginx-isolation.test.mjs`（等待窗口、顺序、app 重启容错、同名替换、
  清理）；更新 `expose-shared`/`fail-clean`/`expose-default`/`auth`/`gateway-portal`/`oauth2-gateway`/
  `inject`/`hardening`/`plugins`/`token`/`upstream-request`/`user-fab`/`security/vendor-and-gateway`；
  删除共享 singleton 断言。
- 文档：更新 `docs/design.md`、`docs/api*.md`、`docs/config*.md`、`docs/cli*.md`、
  `docs/user-fab-inject-design.md`、`docs/input-validation-security.md`。

### 验证结果

- `npx tsc --noEmit` 通过。
- `npm test`（含 `npm run build` 前置构建 + 全量 `test/**/*.test.mjs`）：**602 tests，595 pass，
  0 fail，7 skipped**。另有一次并行全量运行时 `ssh-provider` 的随机 `-L` 端口测试偶发超时，
  单独重跑及最终全量复跑均通过（与本次改动无关的既有随机端口 flake）。
- 真实 localtunnel（全局未打补丁 2.0.2）冒烟：
  - 两个 expose 各自独立 nginx 端口 / master，互不干扰；
  - `Connection: close`（keepalive_timeout 0）生效；
  - app 关闭时网关 502、同一端口重启 app 后自动恢复且 nginx master/tunnel PID 不变；
  - 空闲 68s（>60s）后公网 URL A/B 仍返回 200，tunnel 进程存活、nginx master 数不变；
  - `shutdown()` 后 nginx master 数归 0。
- 真实 nginx 配置验证：`nginx -t` 通过；`client_header_timeout 0` 实测导致连接立即被关闭，
  已改为 `7d`；catch-all 下任意 Host 均由该专属端口服务；注入/认证/oauth2/upstream e2e 通过。

### 多平台实测记录（23 / 24 / 48-Docker）

- **48 本机 Linux（Node 24.11，nginx 1.26.3）**：`npm test` 全绿（602 tests，595 pass / 7 skipped / 0 fail）。
- **48 Docker（aiti/piweb-test:latest，Debian 12，Node 24，nginx 1.22.1）**：容器内 `apt install nginx procps openssh-client` 后 `npm test` 全绿（602 tests，592 pass / 10 skipped / 0 fail）。
  - 实测发现容器以 root 运行时 nginx worker 会掉到编译期用户 www-data，无法读取 0700 实例目录（404/403）；已修复：`generateTunnelNginxMain` 在 POSIX uid=0 时输出 `user <owner>;`（非 root 不发该指令，Windows 不发）。
- **23 macOS 11（Intel，Node 22.23，nginx 1.17.10）**：
  - 修复 `resolveNginx` 增加 `/usr/local/bin/nginx`、`/opt/homebrew/bin/nginx`（brew 的 nginx 不在非交互 SSH PATH 里；修复后 expose/gateway 全部可用）。
  - 关键定向套件 66/66 通过（tunnel-nginx-isolation、auth、gateway-portal、inject、user-fab、upstream-request、expose-shared、tools、token）。
  - 全量 `node --test`：**602 tests，583 pass / 19 skipped / 0 fail（已修复 4 个失败）**：
    1. `tunnel-param-schema` 读旧 `dist/` → 用 `npx tsc -p tsconfig.build.json && node scripts/fix-dts.mjs && node scripts/copy-vendor.mjs` 重建 dist（`npm run build` 的 esbuild 0.28 justget 阶段在 macOS 11 上 dyld 崩溃仍是已知环境限制）；
    2. `fail-clean` 两个 ngrok 下载用例 → 根因是 Gitee 镜像的 ngrok 压缩包被截断（2.3MB vs 官方 12.4MB），justget 多源竞速会把损坏镜像的内容混入合并输出；改为按候选源顺序逐个下载并在每个源后执行 extract+verify（失败再换下一个源），官方源正常时不再被坏镜像污染（同时保留 preferMirrors 时镜像优先、失败自动回退官方）；
    3. `authonly` portal constant-time timing 测试 → 10 轮错误密码会触发 5 次失败即 429 的暴力保护，中位数测到的是快速 429 路径；现在每个测量样本前清空 `brute.json`、预热两条路径并断言每个样本响应为 401。
- **24 Windows（Node 24.13，nginx 1.27.4）**：`ST_TEST_NGINX_BIN` / `SERVICE_TUNNELS_TOOLPATHS` 指向已有 nginx.exe 后，下列套件逐一全绿：`tunnel-nginx-isolation`（含 .cmd 假隧道、等待窗口、nginx 就绪后启动隧道、app 重启容错、同名替换、清理）、`auth`、`inject`、`user-fab`、`gateway-portal`、`upstream-request`、`security/vendor-and-gateway`、`token`、`hardening`、`proxy`、`tools`（含 `downloadedPath` 的 Windows `.cmd` forwarder 缓存探测）。
  - 实测发现并修复：Windows 上整份配置 `slashPaths` 会把 `nginxQuote` 的 `\"` 转义也替换成 `/`（导致 `server_name _` 之外的加引号字符串配置解析失败）——改为只对路径值做 `cfgPath`，不再改整份配置文本；probe inject 能力时 Windows 需传 `-p dirname(bin)` 且路径走 `cfgPath`；测试用假隧道在 Windows 用 `.cjs`（避免家目录 `package.json` `"type":"module"`）。
- **真实 localtunnel 2.0.2（未打补丁客户端）**：48 Linux 上双 expose 隔离、app 重启容错、空闲 68s 后公网 URL 仍 200、`Connection: close`、shutdown 清零均通过（见上）。

### 遗留事项与后续建议

- Windows 上的 per-expose nginx 生命周期（taskkill /T 分支）未在本机做 e2e（Linux 已实测）；
  建议在 Windows 测试机跑 `test/tunnel-nginx-isolation.test.mjs` 的适配版与真实 expose。
- `mode=proxy` 的 basic/token 现在只依赖进程内校验；外部直接访问历史 gateway 端口的场景已不存在，
  如需保留兼容请确认外部消费方。
- `ExposeContext` 从 `gateway` 换成 `gateways` 是内部/库层面 API 变化（公开 `GatewayController`
  导出已按确认删除），升级时请在 CHANGELOG 标注 breaking。
- `TunnelGatewayRegistry` 的 fallback（未传 `gateways` 的直接 `expose()` 调用）只随 `TunnelManager`
  生命周期存在，不自动随 `tunnel.stop` 清理；建议嵌入方显式传 `gateways`，后续可考虑在库层
  统一把 registry 挂到返回对象上暴露 `stop`。
