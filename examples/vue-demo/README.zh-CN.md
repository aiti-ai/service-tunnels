# Vue 示例 —— `service-tunnels run` 的运行靶子

[English](./README.md) · 简体中文

一个真实的 Vue 3 + Vite 应用（15×15 五子棋），用来演示 `service-tunnels run` 的意义：
**一条命令同时启动应用并暴露它监听的端口**，省掉"先起、再找端口、再暴露"的三步。

```bash
node ../../dist/cli.js run --mode proxy --auth none -- npm run dev
```

示例的 npm scripts 就是这条命令的包装：

```bash
npm install                 # 装一次
cd ../.. && npm run build   # 构建 service-tunnels 的 CLI（脚本用的是 ../../dist/cli.js）
cd examples/vue-demo
```

| 脚本 | 暴露方式 | 结果 |
|---|---|---|
| `npm run sts` | 本地 vhost（`--mode proxy --auth none`） | <http://5173.st.localhost:4180>，无隧道、免账号、断网可用 |
| `npm run sts:public` | 公网隧道免认证（`--tunnel localtunnel`） | `https://<随机>.loca.lt`，任何地方可访问，免账号 |
| `npm run sts:auth` | 公网隧道 + 登录（`--tunnel localtunnel --auth auto`） | 同一个隧道，但先过 portal 登录（用 `service-tunnels auth user add …` 建用户） |

额外的暴露参数写在 `--` 之后：

```bash
npm run sts -- --tunnel frpc --auth auto    # 任意隧道类型 + 任意认证 provider
npm run sts -- --port 5180                  # 显式指定端口，跳过自动探测
```

## `run` 在这做了什么

1. 拉起命令（`npm run dev` → `vite`）并监视它的**整棵进程树**——嵌套的 npm/sh/node 层都会扫到，
   不只是直接子进程。
2. 认领**启动之后才出现**的监听端口，所以你本来就跑着的另一个 dev server 永远不会被误暴露；
   `--port` 可覆盖。探测是动态的，`vite` 因 5173 被占自增到 5174 也会自动跟上。
3. 等端口真的能建连（有界等待，`--wait` 默认 30s），再走正常的 `expose` 流程暴露。
4. 前台驻留：Ctrl-C（或应用自己退出）会收掉**整棵子进程树**并停掉暴露；`--keep` 保留隧道
   并打印记录名。

端口、URL 和暴露记录打到 stderr；URL 单独占 stdout 最后一行，所以
`URL=$(npm run sts 2>/dev/null | tail -1)` 也能用。

## play 这个小游戏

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