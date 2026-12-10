/** Simplified Chinese pack: mirrors the keys in en.js. */
export const zhCNMessages = {
  "common.language": "语言",

  "app.eyebrow": "Vue 3 · aiti-devtools 演示页",
  "app.title": "五子棋 · 和这个页面下一盘",
  "app.lede": "选择你先手还是后手，和页面里的电脑对弈。也可以把右侧「给 AI 的说明」交给 AI：点页面角落调试器的准星（Inspect）选中它并发送，AI 就代表你和这个页面下完这一局。",
  "app.metaTitle": "五子棋 · aiti-devtools 演示页",

  "board.label": "五子棋棋盘",
  "board.cellLabel": "第 {row} 行第 {col} 列，{stone}",
  "stone.empty": "空",
  "stone.black": "黑棋",
  "stone.white": "白棋",
  "stone.blackShort": "黑",
  "stone.whiteShort": "白",

  "status.yourTurn": "该你落子 · 你执{stone}",
  "status.thinking": "电脑应手中…",
  "status.youWin": "你赢了",
  "status.computerWin": "页面电脑赢了",

  "tools.undo": "悔棋",
  "tools.restart": "重开",
  "tools.level": "棋力",
  "tools.levelHint": "电脑棋力 1-9，6 为默认",
  "tools.levelAria": "电脑棋力等级，当前 {level}",

  "color.group": "选择先后手",
  "color.first": "我先手",
  "color.second": "我后手",
  "color.noticeFirst": "你执黑先手",
  "color.noticeSecond": "你执白后手，电脑先落子",

  "legend.turn": "你执{human}，页面执{computer}自动应手 · 棋力 {level}",

  "notice.computerThinking": "电脑正在应手，稍等一下",
  "notice.restart": "已重开",
  "notice.undoEmpty": "还没有可悔的棋",
  "notice.level": "电脑棋力 {level} 级",
  "notice.copyFallback": "已选中说明，按 Ctrl/Cmd+C 复制",

  "brief.cardTitle": "给 AI 的说明",
  "brief.tag": "选中即发送",
  "brief.copy": "复制说明",
  "brief.copied": "已复制",
  "brief.hint": "或：准星 Inspect → 点这段文字 → 发送给 AI",
  "brief.textTitle": "【五子棋 · 请你代表我和这个页面对弈】",
  "brief.textRules": "规则：15×15 棋盘，黑棋先行；双方轮流，每次各落一子；横、竖、斜先连成五子者胜。",
  "brief.textLayout": "页面布局：左侧是棋盘，点击棋盘上的格子落子；右侧是这段说明和规则提示。",
  "brief.textOrderBlack": "你执黑，代表我先手；页面执白，会自动应手。",
  "brief.textOrderWhite": "你执白，代表我后手；页面执黑，会先落子，之后自动应手。",
  "brief.textLevel": "右上角「棋力」1–9 可调电脑强弱（默认 6）。",
  "brief.textStart": "请开始游戏，直到分出胜负。",

  "steps.title": "三步开战",
  "steps.one": "点准星：页面角落调试器的 Inspect",
  "steps.two": "选说明：点上面的说明块，确认发送给 AI",
  "steps.three": "下起来：AI 代表你落子，页面电脑自动应手，直到分出胜负",

  "rules.title": "规则与操作",
  "rules.board": "15×15 棋盘，黑棋先行；双方轮流，每次各落一子",
  "rules.win": "横、竖、斜先连成五子者胜；点棋盘上的格子落子",
  "rules.controls": "下方切换「我先手 / 我后手」；右上角「棋力 1–9 / 悔棋 / 重开」",
  "rules.levels": "棋力 6 为默认手感；7–9 会算杀招和更多步数，1–5 更随性",
};
