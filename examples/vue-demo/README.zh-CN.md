# Vue 示例 —— `service-tunnels run` 的运行靶子

[English](./README.md) · 简体中文

一个真实的 Vue 3 + Vite 应用（15×15 五子棋），用来演示 `service-tunnels run` 的意义：
**一条命令同时启动应用并暴露它监听的端口**，省掉"先起、再找端口、再暴露"的三步 —— 而且
**默认就带认证网关**。

```bash
node ../../dist/cli.js run --mode proxy --auth auto -- npm run dev
```

示例的 npm scripts 就是这条命令的包装。

## 准备

```bash
npm install                 # 装一次
cd ../.. && npm run build   # 构建 CLI（脚本用的是 ../../dist/cli.js）
cd examples/vue-demo
```

## 1. 先建用户（面板本身就要登录）

```bash
npm run sts:ui              # 网页管理界面 → http://127.0.0.1:4181
```

面板**默认在登录门后面**（它能建用户、改密码），所以首次访问会被重定向到 portal 登录页。全新安装时
网关启动会打印一个 **break-glass** 账号，用它完成这次登录：

```
UI auth: portal gate on 127.0.0.1:44733/portal-dizzy-dragon (site=default) — sign in before the panel opens
[service-tunnels] portal initial (break-glass) user armed (site=default):
  username=bootstrap-quirky-narwhal  password=<随机>   （同时存到 ~/.config/service-tunnels/initial-user.txt）
```

登录后打开 **Users** → 加一个真实用户（provider `portal`，site `default`）并设密码。命令行等价做法：

```bash
node ../../dist/cli.js auth user add demo --password 'DemoPass123!' --site default
node ../../dist/cli.js auth user list --site default          # 确认
```

真实用户一旦存在，break-glass 账号立即失效，之后用 `demo` 登录。面板与被暴露应用共用同一套用户库，
但 cookie 按 host 隔离，所以两处各登录一次。

> 单用户机器可以用 `node ../../dist/cli.js ui --auth none`（或 `npm run sts:ui -- --auth none`）关闭
> 认证门；那时面板只靠回环 + Host 白名单 + CSRF 保护。

## 2. 暴露出去

| 脚本 | 暴露方式 | 拿到什么 |
|---|---|---|
| `npm run sts` | 本地 vhost **+ 登录**（`--mode proxy --auth auto`） | <http://5173-auth.st.localhost:4180> —— 要第 1 步建的用户 |
| `npm run sts:open` | 本地 vhost **免认证**（`--mode proxy --auth none`） | <http://5173.st.localhost:4180> —— 想对比两种效果时用 |
| `npm run sts:public` | 公网隧道 **+ 登录**（`--tunnel localtunnel --auth auto`） | `https://<随机>.loca.lt` —— 同样的登录，任何地方可达，免账号 |

棋盘是应用，重点其实在它前面：

```bash
$ curl -sI http://5173-auth.st.localhost:4180/ | head -2
HTTP/1.1 302 Found
location: http://5173-auth.st.localhost/portal-<realm>/login?next=/
```

登录后同样的请求才会返回页面——没有会话，dev server 是不可达的。额外的暴露参数写在 `--` 之后：

```bash
npm run sts -- --site services        # 独立的认证域（自己一套用户库）
npm run sts -- --tunnel frpc --auth auto
npm run sts -- --port 5180            # 显式指定端口，跳过自动探测
```

## `run` 在这做了什么

1. 拉起命令（`npm run dev` → `vite`）并监视它的**整棵进程树**——嵌套的 npm/sh/node 层都会扫到，
   不只是直接子进程。
2. 认领**启动之后才出现**的监听端口，所以你本来就跑着的另一个 dev server 永远不会被误暴露；
   `--port` 可覆盖。探测是动态的，`vite` 因 5173 被占自增到 5174 也会自动跟上。
3. 等端口真的能建连（有界等待，`--wait` 默认 30s），再走正常的 `expose` 流程——`--mode proxy
   --auth auto` 就是 vhost + 认证网关。
4. 前台驻留：Ctrl-C（或应用自己退出）会收掉**整棵子进程树**并停掉暴露；`--keep` 保留隧道并
   打印记录名。

端口、URL 和暴露记录打到 stderr；URL 单独占 stdout 最后一行，所以
`URL=$(npm run sts 2>/dev/null | tail -1)` 也能用。

## 玩这个小游戏

- 可以执黑先手，或执白后手（底部切换）。
- 右上角 **Level 1–9** 调电脑强度。
- 右上角还有悔棋 / 重开。
- 界面支持 English、简体中文、繁體中文、한국어（`pi-locale` 驱动，键名与检测规则同 aiti 工作台）。

### 可选：aiti-devtools 集成

`vite.config.js` 挂了 `@aiti-ai/aiti-devtools-vite`，让页面可以被 AI agent 检查并操作
（页面角落的十字准星）。**隧道演示并不需要它**——去掉插件（和 `launcherTag` 辅助函数），
`npm run sts` 照常工作。它默认指向 `http://127.0.0.1:30141`，可用 `AITI_AI_URL` 覆盖。
这里把 MCP 注册关掉了（`mcp: { register: false }`），跑示例不会改写你机器上的 agent CLI 配置。

## 目录

- `src/game.js` —— 纯规则（落子、胜负、悔棋、电脑强度）。
- `src/brief.js` —— 当前语言的 AI 任务说明。
- `src/i18n/` —— 语言注册表、翻译辅助与文案包。
- `src/App.vue`、`src/style.css` —— 棋盘 UI。
- `test/` —— 规则与 i18n 键一致性的 `node --test` 用例。

## License

MIT（与主包一致）。