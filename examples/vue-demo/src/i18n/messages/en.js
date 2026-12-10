/**
 * English pack: every key the demo UI asks for.
 * Other locales mirror these keys exactly (see test/i18n.test.mjs).
 */
export const enMessages = {
  "common.language": "Language",

  "app.eyebrow": "Vue 3 · aiti-devtools demo",
  "app.title": "Gomoku · play this page",
  "app.lede": "Pick black or white and play against the page computer. You can also hand the brief on the right to an AI: click the debugger crosshair (Inspect) in the page corner, select the brief and send it, and the AI plays this game on your behalf.",
  "app.metaTitle": "Gomoku · aiti-devtools demo",

  "board.label": "Gomoku board",
  "board.cellLabel": "Row {row}, column {col}, {stone}",
  "stone.empty": "empty",
  "stone.black": "black",
  "stone.white": "white",
  "stone.blackShort": "black",
  "stone.whiteShort": "white",

  "status.yourTurn": "Your move · you play {stone}",
  "status.thinking": "Computer is thinking…",
  "status.youWin": "You win",
  "status.computerWin": "The page computer wins",

  "tools.undo": "Undo",
  "tools.restart": "Restart",
  "tools.level": "Level",
  "tools.levelHint": "Computer level 1-9, 6 is the default",
  "tools.levelAria": "Computer playing level, currently {level}",

  "color.group": "Choose who moves first",
  "color.first": "I move first",
  "color.second": "I move second",
  "color.noticeFirst": "You play black and move first",
  "color.noticeSecond": "You play white; the computer moves first",

  "legend.turn": "You play {human}, the page plays {computer} · level {level}",

  "notice.computerThinking": "The computer is about to move, one moment",
  "notice.restart": "Board restarted",
  "notice.undoEmpty": "Nothing to undo yet",
  "notice.level": "Computer level {level}",
  "notice.copyFallback": "Brief selected, press Ctrl/Cmd+C to copy",

  "brief.cardTitle": "Brief for the AI",
  "brief.tag": "select and send",
  "brief.copy": "Copy brief",
  "brief.copied": "Copied",
  "brief.hint": "Or: crosshair Inspect → click this text → send to the AI",
  "brief.textTitle": "[Gomoku · play this page on my behalf]",
  "brief.textRules": "Rules: 15×15 board, black first; alternate one stone per turn; five in a row horizontally, vertically or diagonally wins.",
  "brief.textLayout": "Layout: board on the left, click a cell to move; the brief and rules are on the right.",
  "brief.textOrderBlack": "You play black, moving first for me; the page plays white and answers automatically.",
  "brief.textOrderWhite": "You play white, moving second for me; the page plays black first, then answers automatically.",
  "brief.textLevel": "Level picker (1–9, top right) sets computer strength; default 6.",
  "brief.textStart": "Play until the game is decided.",

  "steps.title": "Three steps to play",
  "steps.one": "Click the crosshair: the debugger's Inspect in the page corner",
  "steps.two": "Select the brief: click the block above and confirm sending it to the AI",
  "steps.three": "Play: the AI moves for you, the page answers, until the game is decided",

  "rules.title": "Rules and controls",
  "rules.board": "15×15 board, black moves first; players alternate one stone per turn",
  "rules.win": "Five in a row horizontally, vertically or diagonally wins; click a cell to move",
  "rules.controls": "Switch first/second mover below; level 1–9, undo and restart at the top right",
  "rules.levels": "Level 6 is the default feel; 7–9 plan force-wins and look further ahead, 1–5 are more casual",
};
