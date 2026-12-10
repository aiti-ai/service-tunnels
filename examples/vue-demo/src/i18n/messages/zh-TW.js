/** Traditional Chinese pack: mirrors the keys in en.js. */
export const zhTWMessages = {
  "common.language": "語言",

  "app.eyebrow": "Vue 3 · aiti-devtools 示範頁",
  "app.title": "五子棋 · 和這個頁面下一盤",
  "app.lede": "選擇你先手還是後手，和頁面裡的電腦對弈。也可以把右側「給 AI 的說明」交給 AI：點頁面角落偵錯器的準星（Inspect）選取它並送出，AI 就代表你和這個頁面下完這一局。",
  "app.metaTitle": "五子棋 · aiti-devtools 示範頁",

  "board.label": "五子棋棋盤",
  "board.cellLabel": "第 {row} 列第 {col} 行，{stone}",
  "stone.empty": "空",
  "stone.black": "黑棋",
  "stone.white": "白棋",
  "stone.blackShort": "黑",
  "stone.whiteShort": "白",

  "status.yourTurn": "該你落子 · 你執{stone}",
  "status.thinking": "電腦應手中…",
  "status.youWin": "你贏了",
  "status.computerWin": "頁面電腦贏了",

  "tools.undo": "悔棋",
  "tools.restart": "重開",
  "tools.level": "棋力",
  "tools.levelHint": "電腦棋力 1-9，6 為預設",
  "tools.levelAria": "電腦棋力等級，目前 {level}",

  "color.group": "選擇先後手",
  "color.first": "我先手",
  "color.second": "我後手",
  "color.noticeFirst": "你執黑先手",
  "color.noticeSecond": "你執白後手，電腦先落子",

  "legend.turn": "你執{human}，頁面執{computer}自動應手 · 棋力 {level}",

  "notice.computerThinking": "電腦正在應手，稍等一下",
  "notice.restart": "已重開",
  "notice.undoEmpty": "還沒有可悔的棋",
  "notice.level": "電腦棋力 {level} 級",
  "notice.copyFallback": "已選取說明，按 Ctrl/Cmd+C 複製",

  "brief.cardTitle": "給 AI 的說明",
  "brief.tag": "選取即送出",
  "brief.copy": "複製說明",
  "brief.copied": "已複製",
  "brief.hint": "或：準星 Inspect → 點這段文字 → 送給 AI",
  "brief.textTitle": "【五子棋 · 請你代表我和這個頁面對弈】",
  "brief.textRules": "規則：15×15 棋盤，黑棋先行；雙方輪流，每次各落一子；橫、豎、斜先連成五子者勝。",
  "brief.textLayout": "頁面配置：左側是棋盤，點擊棋盤上的格子落子；右側是這段說明和規則提示。",
  "brief.textOrderBlack": "你執黑，代表我先手；頁面執白，會自動應手。",
  "brief.textOrderWhite": "你執白，代表我後手；頁面執黑，會先落子，之後自動應手。",
  "brief.textLevel": "右上角「棋力」1–9 可調電腦強弱（預設 6）。",
  "brief.textStart": "請開始遊戲，直到分出勝負。",

  "steps.title": "三步開戰",
  "steps.one": "點準星：頁面角落偵錯器的 Inspect",
  "steps.two": "選說明：點上面的說明區塊，確認送給 AI",
  "steps.three": "下起來：AI 代表你落子，頁面電腦自動應手，直到分出勝負",

  "rules.title": "規則與操作",
  "rules.board": "15×15 棋盤，黑棋先行；雙方輪流，每次各落一子",
  "rules.win": "橫、豎、斜先連成五子者勝；點棋盤上的格子落子",
  "rules.controls": "下方切換「我先手 / 我後手」；右上角「棋力 1–9 / 悔棋 / 重開」",
  "rules.levels": "棋力 6 為預設手感；7–9 會算殺招和更多步數，1–5 更隨性",
};
