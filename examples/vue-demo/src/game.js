/**
 * Pure gomoku rules, no Vue dependency: the board UI and the AI side share one
 * rule set. A human (or an AI standing in for them) plays the page computer -
 * black and first, or white and second (switchable in the page) - while the
 * page answers automatically. 15×15, black first, five in a row wins.
 * Coordinates start at (0,0) top-left; rows go down, columns go right.
 */

export const SIZE = 15;
export const EMPTY = ".";
export const BLACK = "X";
export const WHITE = "O";

/** Computer strength: 1-9, where 6 is the original heuristic. */
export const LEVEL_MIN = 1;
export const LEVEL_MAX = 9;
export const LEVEL_DEFAULT = 6;

/* Per-level knobs:
   jitter/pool/power/rival -> the scored weighted lottery (levels 1-6)
   tactics                -> force-win and threat-block rules (levels 7-9)
   depth/width/budget     -> alpha-beta search (levels 7-9) */
const LEVELS = {
  1: { jitter: 0.95, pool: 30, power: 0.30, rival: 0.55, tactics: false, depth: 0, width: 0, budget: 0 },
  2: { jitter: 0.80, pool: 20, power: 0.38, rival: 0.70, tactics: false, depth: 0, width: 0, budget: 0 },
  3: { jitter: 0.62, pool: 12, power: 0.46, rival: 0.90, tactics: false, depth: 0, width: 0, budget: 0 },
  4: { jitter: 0.45, pool: 8, power: 0.52, rival: 1.02, tactics: false, depth: 0, width: 0, budget: 0 },
  5: { jitter: 0.34, pool: 6, power: 0.56, rival: 1.08, tactics: false, depth: 0, width: 0, budget: 0 },
  6: { jitter: 0.25, pool: 5, power: 0.60, rival: 1.15, tactics: false, depth: 0, width: 0, budget: 0 },
  7: { jitter: 0.10, pool: 3, power: 0.80, rival: 1.28, tactics: true, depth: 3, width: 12, budget: 20000 },
  8: { jitter: 0.04, pool: 2, power: 0.92, rival: 1.38, tactics: true, depth: 4, width: 11, budget: 45000 },
  9: { jitter: 0.00, pool: 1, power: 1.00, rival: 1.34, tactics: true, depth: 6, width: 9, budget: 80000 },
};

const DIRECTIONS = [
  [0, 1],
  [1, 0],
  [1, 1],
  [1, -1],
];

export function otherColor(color) {
  return color === BLACK ? WHITE : BLACK;
}

export function createGame(humanColor = BLACK) {
  return {
    size: SIZE,
    grid: Array.from({ length: SIZE }, () => new Array(SIZE).fill(EMPTY)),
    turn: BLACK,
    winner: null,
    winLine: [],
    last: null,
    history: [],
    humanColor: humanColor === WHITE ? WHITE : BLACK,
    level: LEVEL_DEFAULT,
  };
}

export function computerColorOf(game) {
  return otherColor(game.humanColor);
}

export function reset(game) {
  game.size = SIZE;
  game.grid = Array.from({ length: SIZE }, () => new Array(SIZE).fill(EMPTY));
  game.turn = BLACK;
  game.winner = null;
  game.winLine = [];
  game.last = null;
  game.history = [];
  return { ok: true };
}

export function setHumanColor(game, color) {
  game.humanColor = color === WHITE ? WHITE : BLACK;
  return reset(game);
}

function inBounds(game, r, c) {
  return r >= 0 && r < game.size && c >= 0 && c < game.size;
}

export function checkWin(grid, r, c) {
  const color = grid[r]?.[c];
  if (!color || color === EMPTY) return null;
  for (const [dr, dc] of DIRECTIONS) {
    const cells = [[r, c]];
    for (const sign of [1, -1]) {
      let nr = r + dr * sign;
      let nc = c + dc * sign;
      while (grid[nr]?.[nc] === color) {
        cells.push([nr, nc]);
        nr += dr * sign;
        nc += dc * sign;
      }
    }
    if (cells.length >= 5) return sortLine(cells);
  }
  return null;
}

/** Normalize a winning run (sorted by row, then column): keep the first five cells of a longer run. */
function sortLine(cells) {
  const sorted = [...cells].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  return sorted.length > 5 ? sorted.slice(0, 5) : sorted;
}

export function place(game, r, c) {
  const row = Number(r);
  const col = Number(c);
  if (!Number.isInteger(row) || !Number.isInteger(col)) return { ok: false, error: "row/col must be integers" };
  if (!inBounds(game, row, col)) return { ok: false, error: `out of bounds: (${row}, ${col}); board is 0..${game.size - 1}` };
  if (game.winner) return { ok: false, error: `game over: ${game.winner} won; call reset()` };
  if (game.grid[row][col] !== EMPTY) return { ok: false, error: `occupied: (${row}, ${col})` };

  const color = game.turn;
  game.grid[row][col] = color;
  game.last = { r: row, c: col, color };
  game.history.push({ r: row, c: col, color });
  const win = checkWin(game.grid, row, col);
  if (win) {
    game.winner = color;
    game.winLine = win;
  } else {
    game.turn = otherColor(color);
  }
  return { ok: true, state: snapshot(game) };
}

/** Undo: drop my last move plus the computer replies after it, back to my turn. */
export function undo(game) {
  const mine = game.humanColor;
  let cut = -1;
  for (let i = game.history.length - 1; i >= 0; i--) {
    if (game.history[i].color === mine) { cut = i; break; }
  }
  if (cut < 0) return { ok: false, error: "nothing to undo" };
  game.history = game.history.slice(0, cut);
  rebuildGrid(game);
  const last = game.history[game.history.length - 1] ?? null;
  game.winner = null;
  game.winLine = [];
  game.last = last ? { ...last } : null;
  game.turn = mine;
  return { ok: true, state: snapshot(game) };
}

function rebuildGrid(game) {
  game.grid = Array.from({ length: game.size }, () => new Array(game.size).fill(EMPTY));
  for (const m of game.history) game.grid[m.r][m.c] = m.color;
}

export function snapshot(game) {
  return {
    size: game.size,
    board: game.grid.map((row) => row.join("")),
    turn: game.turn,
    winner: game.winner,
    winLine: game.winLine.map(([r, c]) => ({ r, c })),
    last: game.last ? { ...game.last } : null,
    moves: game.history.length,
    humanColor: game.humanColor,
    computerColor: computerColorOf(game),
    level: game.level,
  };
}

/** Clamp a level into 1-9 and return its full knob set. */
export function levelConfig(level) {
  const raw = Number(level);
  const safe = Number.isFinite(raw) ? Math.min(LEVEL_MAX, Math.max(LEVEL_MIN, Math.round(raw))) : LEVEL_DEFAULT;
  return { level: safe, ...LEVELS[safe] };
}

/** Set the computer strength; the next computer move uses it. */
export function setLevel(game, level) {
  game.level = levelConfig(level).level;
  return game.level;
}

/** ASCII board with row/column numbers, handy for pasting a game into a conversation. */
export function boardText(game) {
  const pad = (n) => String(n).padStart(2, " ");
  const header = "    " + Array.from({ length: game.size }, (_, c) => pad(c)).join(" ");
  const rows = game.grid.map((row, r) => pad(r) + "  " + row.map((cell) => (cell === EMPTY ? " ." : " " + cell)).join(" "));
  const status = game.winner ? `winner=${game.winner}` : `turn=${game.turn}`;
  return [header, ...rows, `${status} moves=${game.history.length}`].join("\n");
}

/* ── Page computer: take a win, block a five, then pick by scored lottery ── */

const SHAPE_SCORE = {
  five: 10_000_000,
  openFour: 1_000_000,
  four: 120_000,
  openThree: 12_000,
  three: 1_200,
  openTwo: 180,
  two: 40,
  one: 4,
};

const WIN_SCORE = 1e9;

function shapeScore(count, openEnds) {
  if (count >= 5) return SHAPE_SCORE.five;
  if (count === 4 && openEnds === 2) return SHAPE_SCORE.openFour;
  if (count === 4 && openEnds === 1) return SHAPE_SCORE.four;
  if (count === 3 && openEnds === 2) return SHAPE_SCORE.openThree;
  if (count === 3 && openEnds === 1) return SHAPE_SCORE.three;
  if (count === 2 && openEnds === 2) return SHAPE_SCORE.openTwo;
  if (count === 2 && openEnds === 1) return SHAPE_SCORE.two;
  if (count === 1 && openEnds === 2) return SHAPE_SCORE.one;
  return 0;
}

function countLine(grid, size, r, c, dr, dc, color) {
  let count = 1;
  let openEnds = 0;
  for (const sign of [1, -1]) {
    let nr = r + dr * sign;
    let nc = c + dc * sign;
    while (nr >= 0 && nr < size && nc >= 0 && nc < size && grid[nr][nc] === color) {
      count += 1;
      nr += dr * sign;
      nc += dc * sign;
    }
    if (nr >= 0 && nr < size && nc >= 0 && nc < size && grid[nr][nc] === EMPTY) openEnds += 1;
  }
  return { count, openEnds };
}

function winsAt(grid, size, r, c, color) {
  for (const [dr, dc] of DIRECTIONS) {
    if (countLine(grid, size, r, c, dr, dc, color).count >= 5) return true;
  }
  return false;
}

function wouldWin(game, r, c, color) {
  return winsAt(game.grid, game.size, r, c, color);
}

function scoreCellOn(grid, size, r, c, color) {
  let score = 0;
  for (const [dr, dc] of DIRECTIONS) {
    const { count, openEnds } = countLine(grid, size, r, c, dr, dc, color);
    score += shapeScore(count, openEnds);
  }
  return score;
}

/** Pattern value of one side, counting each run once from its first cell. */
function patternScore(grid, size, color) {
  let score = 0;
  let fours = 0;
  let openThrees = 0;
  let openFours = 0;
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (grid[r][c] !== color) continue;
      for (const [dr, dc] of DIRECTIONS) {
        const pr = r - dr;
        const pc = c - dc;
        const prevSame = pr >= 0 && pr < size && pc >= 0 && pc < size && grid[pr][pc] === color;
        if (prevSame) continue;
        const { count, openEnds } = countLine(grid, size, r, c, dr, dc, color);
        if (count >= 5) { score += 1e7; continue; }
        if (count === 4 && openEnds === 2) { score += 3e6; openFours += 1; }
        else if (count === 4 && openEnds === 1) { score += 3e5; fours += 1; }
        else if (count === 3 && openEnds === 2) { score += 5e4; openThrees += 1; }
        else if (count === 3 && openEnds === 1) score += 1e3;
        else if (count === 2 && openEnds === 2) score += 2e2;
        else if (count === 2 && openEnds === 1) score += 50;
        else if (count === 1 && openEnds === 2) score += 10;
      }
    }
  }
  if (openFours >= 1) score += 2e6;
  else if (fours >= 1 && openThrees >= 1) score += 8e5;
  else if (openThrees >= 2) score += 5e5;
  return score;
}

function sideValue(grid, size, color, rivalWeight) {
  return patternScore(grid, size, color) - rivalWeight * patternScore(grid, size, otherColor(color));
}

function shapeAfter(grid, size, r, c, color) {
  let openFour = 0;
  let four = 0;
  let openThree = 0;
  for (const [dr, dc] of DIRECTIONS) {
    const { count, openEnds } = countLine(grid, size, r, c, dr, dc, color);
    if (count >= 5) return { five: true, openFour: 0, four: 0, openThree: 0 };
    if (count === 4 && openEnds === 2) openFour += 1;
    else if (count === 4 && openEnds === 1) four += 1;
    else if (count === 3 && openEnds === 2) openThree += 1;
  }
  return { five: false, openFour, four, openThree };
}

/** A move that forces a win: five, open four, four+three, or double three. */
function isKillMove(grid, size, r, c, color) {
  grid[r][c] = color;
  const shape = shapeAfter(grid, size, r, c, color);
  grid[r][c] = EMPTY;
  if (shape.five || shape.openFour >= 1) return true;
  if (shape.four >= 1 && shape.openThree >= 1) return true;
  return shape.openThree >= 2;
}

function neighborCells(grid, size) {
  const cells = [];
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (grid[r][c] !== EMPTY) continue;
      let near = false;
      for (let dr = -2; dr <= 2 && !near; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const nr = r + dr;
          const nc = c + dc;
          if (nr < 0 || nr >= size || nc < 0 || nc >= size) continue;
          if (grid[nr][nc] !== EMPTY) { near = true; break; }
        }
      }
      if (near) cells.push({ r, c });
    }
  }
  return cells;
}

function rankedPick(grid, size, cells, color, preferDefense) {
  const rival = otherColor(color);
  const center = Math.floor(size / 2);
  const ranked = cells.map((cell) => {
    const attack = scoreCellOn(grid, size, cell.r, cell.c, color);
    const defense = scoreCellOn(grid, size, cell.r, cell.c, rival);
    const bias = (center - Math.abs(cell.r - center)) + (center - Math.abs(cell.c - center));
    return { cell, s: attack * (preferDefense ? 0.9 : 1.2) + defense + bias * 0.5 };
  });
  ranked.sort((a, b) => b.s - a.s);
  return ranked.map((entry) => entry.cell);
}

function orderedCandidates(grid, size, color, width) {
  return rankedPick(grid, size, neighborCells(grid, size), color, false).slice(0, width);
}

/** Alpha-beta over (computer, human) plies; scores are from `color`'s view. */
function negamax(grid, size, color, depth, width, alpha, beta, rivalWeight, budget) {
  budget.nodes -= 1;
  const cands = orderedCandidates(grid, size, color, width);
  if (!cands.length) return { score: 0, move: null };
  let bestScore = -Infinity;
  let bestMove = cands[0];
  for (const cell of cands) {
    if (budget.nodes <= 0) break;
    grid[cell.r][cell.c] = color;
    let score;
    if (winsAt(grid, size, cell.r, cell.c, color)) score = WIN_SCORE - (64 - depth);
    else if (depth <= 1) score = sideValue(grid, size, color, rivalWeight);
    else {
      const sub = negamax(grid, size, otherColor(color), depth - 1, Math.max(6, width - 1), -beta, -alpha, rivalWeight, budget);
      score = -sub.score;
    }
    grid[cell.r][cell.c] = EMPTY;
    if (score > bestScore) { bestScore = score; bestMove = cell; }
    if (score > alpha) alpha = score;
    if (alpha >= beta) break;
  }
  return { score: bestScore, move: bestMove };
}

/** Pick the next move for the side to play (the page computer).
 *  Level 6 reproduces the original heuristic; 1-5 loosen it,
 *  7-9 add force-win/threat rules plus an alpha-beta search. */
export function pickComputerMove(game, level) {
  if (game.winner) return null;
  const size = game.size;
  const center = Math.floor(size / 2);
  const cfg = levelConfig(level == null ? game.level : level);
  if (!game.history.length) return { r: center, c: center };

  const me = game.turn;
  const rival = otherColor(me);
  const empty = [];
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (game.grid[r][c] === EMPTY) empty.push({ r, c });
    }
  }
  if (!empty.length) return null;

  for (const cell of empty) if (wouldWin(game, cell.r, cell.c, me)) return cell;

  const blocks = empty.filter((cell) => wouldWin(game, cell.r, cell.c, rival));
  if (blocks.length) return rankedPick(game.grid, size, blocks, me, true)[0];

  if (cfg.tactics) {
    const mineKill = empty.filter((cell) => isKillMove(game.grid, size, cell.r, cell.c, me));
    if (mineKill.length) {
      let best = mineKill[0];
      let bestValue = -Infinity;
      for (const cell of mineKill) {
        game.grid[cell.r][cell.c] = me;
        const value = sideValue(game.grid, size, me, cfg.rival);
        game.grid[cell.r][cell.c] = EMPTY;
        if (value > bestValue) { bestValue = value; best = cell; }
      }
      return best;
    }
    const oppKill = empty.filter((cell) => isKillMove(game.grid, size, cell.r, cell.c, rival));
    if (oppKill.length) return rankedPick(game.grid, size, oppKill, me, true)[0];
    if (cfg.depth > 0) {
      const result = negamax(game.grid, size, me, cfg.depth, cfg.width, -Infinity, Infinity, cfg.rival, { nodes: cfg.budget });
      if (result.move) return result.move;
    }
  }

  // Jittered weighted lottery: strong cells are likely, near-strong ones possible.
  const scored = empty.map((cell) => {
    const attack = scoreCellOn(game.grid, size, cell.r, cell.c, me);
    const defense = scoreCellOn(game.grid, size, cell.r, cell.c, rival);
    const bias = (center - Math.abs(cell.r - center)) + (center - Math.abs(cell.c - center));
    const raw = attack * 1.05 + defense * cfg.rival + bias * 0.5;
    return { cell, score: raw * (1 + (Math.random() * 2 - 1) * cfg.jitter) };
  });
  scored.sort((a, b) => b.score - a.score);
  const pool = scored.slice(0, cfg.pool).filter((entry) => entry.score > 0);
  if (!pool.length) return scored[0].cell;

  const weights = pool.map((entry) => Math.pow(entry.score, cfg.power));
  const total = weights.reduce((sum, w) => sum + w, 0);
  let roll = Math.random() * total;
  for (let i = 0; i < pool.length; i += 1) {
    roll -= weights[i];
    if (roll <= 0) return pool[i].cell;
  }
  return pool[pool.length - 1].cell;
}
