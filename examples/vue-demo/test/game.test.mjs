import assert from "node:assert/strict";
import test from "node:test";
import {
  BLACK, EMPTY, LEVEL_DEFAULT, LEVEL_MAX, LEVEL_MIN, WHITE,
  boardText, checkWin, computerColorOf, createGame, levelConfig, otherColor, pickComputerMove,
  place, reset, setHumanColor, setLevel, snapshot, undo,
} from "../src/game.js";
import { AI_BRIEF_LIMIT, buildBrief } from "../src/brief.js";

function withBoard(stones, turn, humanColor = BLACK) {
  const game = createGame(humanColor);
  for (const [r, c, color] of stones) {
    game.grid[r][c] = color;
    game.history.push({ r, c, color });
  }
  game.turn = turn;
  return game;
}

function blackFiveInRow() {
  const game = createGame(BLACK);
  const moves = [[0, 0], [1, 0], [0, 1], [1, 1], [0, 2], [1, 2], [0, 3], [1, 3], [0, 4]];
  for (const [r, c] of moves) place(game, r, c);
  return game;
}

test("createGame: 15×15 empty board, black first, human black by default", () => {
  const game = createGame();
  assert.equal(game.size, 15);
  assert.equal(game.humanColor, BLACK);
  assert.equal(computerColorOf(game), WHITE);
  assert.equal(game.turn, BLACK);
  assert.equal(game.level, LEVEL_DEFAULT);
  assert.ok(game.grid.every((row) => row.length === 15 && row.every((cell) => cell === EMPTY)));
  assert.equal(createGame(WHITE).humanColor, WHITE);
  assert.equal(computerColorOf(createGame(WHITE)), BLACK);
  assert.equal(otherColor(BLACK), WHITE);
});

test("place: turns alternate one stone at a time; illegal moves are rejected", () => {
  const game = createGame(BLACK);
  assert.equal(place(game, 7, 7).ok, true);
  assert.equal(game.turn, WHITE);
  assert.equal(place(game, 8, 8).ok, true);
  assert.equal(game.turn, BLACK);
  assert.equal(place(game, 8, 8).ok, false, "occupied");
  assert.equal(place(game, -1, 0).ok, false, "out of bounds");
  assert.equal(place(game, 15, 0).ok, false, "out of bounds");
  assert.equal(place(game, 1.5, 2).ok, false, "not an integer");
  assert.equal(game.history.length, 2);
});

test("checkWin / place: horizontal, vertical and both diagonals win and expose the line", () => {
  const game = blackFiveInRow();
  assert.equal(game.winner, BLACK);
  assert.equal(game.winLine.length, 5);
  assert.deepEqual(game.winLine, [[0, 0], [0, 1], [0, 2], [0, 3], [0, 4]]);
  assert.equal(place(game, 9, 9).ok, false, "game over rejects further moves");

  const vertical = withBoard([[0, 3, BLACK], [1, 3, BLACK], [2, 3, BLACK], [3, 3, BLACK], [4, 3, BLACK]], BLACK);
  assert.ok(checkWin(vertical.grid, 2, 3));
  const diagonal = withBoard([[0, 0, WHITE], [1, 1, WHITE], [2, 2, WHITE], [3, 3, WHITE], [4, 4, WHITE]], WHITE);
  assert.ok(checkWin(diagonal.grid, 4, 4));
  const anti = withBoard([[0, 4, BLACK], [1, 3, BLACK], [2, 2, BLACK], [3, 1, BLACK], [4, 0, BLACK]], BLACK);
  assert.ok(checkWin(anti.grid, 0, 4));
  const four = withBoard([[0, 0, BLACK], [0, 1, BLACK], [0, 2, BLACK], [0, 3, BLACK]], BLACK);
  assert.equal(checkWin(four.grid, 0, 3), null);
});

test("setHumanColor: switching sides clears the board and swaps colors", () => {
  const game = createGame(BLACK);
  place(game, 7, 7);
  setHumanColor(game, WHITE);
  assert.equal(game.humanColor, WHITE);
  assert.equal(computerColorOf(game), BLACK);
  assert.equal(game.history.length, 0);
  assert.equal(game.turn, BLACK);
  assert.equal(snapshot(game).humanColor, WHITE);
  assert.equal(snapshot(game).computerColor, BLACK);
  setHumanColor(game, BLACK);
  assert.equal(game.humanColor, BLACK);
});

test("undo: removes my last move and the replies after it, back to my turn", () => {
  // Human is black and moves first: undo after black+white returns to an empty black turn.
  const first = createGame(BLACK);
  place(first, 7, 7);
  place(first, 8, 8);
  assert.equal(first.turn, BLACK);
  assert.equal(undo(first).ok, true);
  assert.equal(first.history.length, 0);
  assert.equal(first.turn, BLACK);

  // Human is white and moves second: undo only removes the white stone.
  const second = createGame(WHITE);
  place(second, 7, 7);   // computer black
  place(second, 8, 8);   // human white
  place(second, 7, 8);   // computer black
  assert.equal(second.turn, WHITE);
  assert.equal(undo(second).ok, true);
  assert.equal(second.history.length, 1, "computer's first move kept");
  assert.equal(second.turn, WHITE);

  const onlyComputer = createGame(WHITE);
  place(onlyComputer, 7, 7);
  assert.equal(undo(onlyComputer).ok, false, "no human move yet");
});

test("reset: clears the board back to black's turn and keeps the level", () => {
  const game = createGame(WHITE);
  setLevel(game, 8);
  place(game, 7, 7);
  place(game, 8, 8);
  assert.equal(reset(game).ok, true);
  assert.equal(game.history.length, 0);
  assert.equal(game.turn, BLACK);
  assert.equal(game.humanColor, WHITE);
  assert.equal(game.level, 8, "the chosen strength survives a restart");
});

test("pickComputerMove: center on an empty board, win when possible, block a five", () => {
  const opening = createGame(WHITE);
  assert.deepEqual(pickComputerMove(opening), { r: 7, c: 7 });

  // Computer is white with four in a row (7,3..7,6) and to move: complete the five.
  const winning = withBoard([
    [7, 3, WHITE], [7, 4, WHITE], [7, 5, WHITE], [7, 6, WHITE],
    [0, 0, BLACK], [0, 1, BLACK],
  ], WHITE);
  const winMove = pickComputerMove(winning);
  assert.ok(winMove.r === 7 && (winMove.c === 2 || winMove.c === 7), JSON.stringify(winMove));

  // Human black has four in a row (7,3..7,6) and it is white's turn: block it.
  const blocking = withBoard([
    [7, 3, BLACK], [7, 4, BLACK], [7, 5, BLACK], [7, 6, BLACK],
    [0, 0, WHITE],
  ], WHITE);
  const blockMove = pickComputerMove(blocking);
  assert.ok(blockMove.r === 7 && (blockMove.c === 2 || blockMove.c === 7), JSON.stringify(blockMove));
});

test("setLevel / levelConfig: clamps to 1-9 and keeps the forced-win path at level 9", () => {
  const game = createGame(BLACK);
  assert.equal(setLevel(game, 99), LEVEL_MAX);
  assert.equal(setLevel(game, -3), LEVEL_MIN);
  assert.equal(setLevel(game, 4.6), 5);
  assert.equal(setLevel(game, Number.NaN), LEVEL_DEFAULT);
  assert.deepEqual(levelConfig(7).depth > 0, true);
  assert.deepEqual(levelConfig(6).tactics, false);

  // A forced five is still taken at the strongest level.
  const winning = withBoard([
    [7, 3, WHITE], [7, 4, WHITE], [7, 5, WHITE], [7, 6, WHITE],
    [0, 0, BLACK], [0, 1, BLACK],
  ], WHITE);
  const move = pickComputerMove(winning, 9);
  assert.ok(move.r === 7 && (move.c === 2 || move.c === 7), JSON.stringify(move));
});

test("pickComputerMove at level 9: blocks a rival open three before it becomes an open four", () => {
  // Black has 5,5-6,5-7,5, open at both ends; white must close one end now.
  const game = withBoard([
    [5, 5, BLACK], [6, 5, BLACK], [7, 5, BLACK],
    [0, 0, WHITE], [0, 1, WHITE], [14, 14, WHITE],
  ], WHITE);
  const move = pickComputerMove(game, 9);
  assert.equal(move.c, 5);
  assert.ok(move.r === 4 || move.r === 8, JSON.stringify(move));
});

test("boardText: row/column numbers plus turn info", () => {
  const game = createGame(BLACK);
  place(game, 7, 7);
  const text = boardText(game);
  const lines = text.split("\n");
  assert.equal(lines.length, 15 + 2);
  assert.match(lines[0], /^ {4,5}0/);
  assert.match(lines[1], /^ *0/);
  assert.match(text, /turn=O moves=1/);
});

test("buildBrief: readable, states the turn order and rules, fits the payload cap", () => {
  const first = buildBrief(BLACK, "en");
  for (const fragment of ["You play black", "moving first", "the page plays white", "answers automatically"]) {
    assert.ok(first.includes(fragment), `missing ${fragment}`);
  }
  for (const rule of ["15×15 board", "alternate one stone per turn", "five in a row", "Play until the game is decided"]) {
    assert.ok(first.includes(rule), `missing rule: ${rule}`);
  }

  const second = buildBrief(WHITE, "en");
  for (const fragment of ["You play white", "moving second", "the page plays black first"]) {
    assert.ok(second.includes(fragment), `missing ${fragment}`);
  }

  const chinese = buildBrief(BLACK, "zh-CN");
  for (const fragment of ["你执黑", "代表我先手", "页面执白", "自动应手"]) {
    assert.ok(chinese.includes(fragment), `missing ${fragment}`);
  }
});

test("buildBrief: every locale fits the payload cap and stays non-technical", () => {
  for (const localeId of ["en", "zh-CN", "zh-TW", "ko"]) {
    for (const color of [BLACK, WHITE]) {
      const brief = buildBrief(color, localeId);
      assert.ok(brief.length > 0, `${localeId}/${color}: empty`);
      assert.ok(brief.length <= AI_BRIEF_LIMIT, `${localeId}/${color}: ${brief.length} > ${AI_BRIEF_LIMIT}`);
      assert.equal(brief.includes("__gomoku"), false, `${localeId}: brief stays non-technical`);
      assert.equal(brief.includes("page_exec"), false, `${localeId}: brief stays non-technical`);
      assert.equal(brief.includes("API"), false, `${localeId}: brief stays non-technical`);
    }
  }
});
