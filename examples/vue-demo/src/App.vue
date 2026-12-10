<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, watchEffect } from "vue";
import {
  BLACK, EMPTY, LEVEL_MAX, WHITE,
  boardText, computerColorOf, createGame, pickComputerMove, place, reset, setHumanColor, setLevel, snapshot, undo,
} from "./game.js";
import { buildBrief } from "./brief.js";
import { LOCALES, locale, setLocale, t } from "./i18n/index.js";

const game = reactive(createGame(BLACK));
const notice = ref(null); // { key, params }: re-translated when the locale changes
const copied = ref(false);
let noticeTimer = null;
let copiedTimer = null;
let computerTimer = null;

const humanColor = computed(() => game.humanColor);
const computerColor = computed(() => computerColorOf(game));
const brief = computed(() => buildBrief(game.humanColor, locale.value));

/** Short color name for sentences ("you play black"). */
function colorShort(color) {
  return color === BLACK ? t("stone.blackShort") : t("stone.whiteShort");
}

/** Long color name for the board's cell labels ("row 3, column 4, black"). */
function colorLong(color) {
  return color === BLACK ? t("stone.black") : t("stone.white");
}

const statusText = computed(() => {
  if (game.winner) {
    return game.winner === humanColor.value ? t("status.youWin") : t("status.computerWin");
  }
  if (game.turn === humanColor.value) {
    return t("status.yourTurn", { stone: colorShort(humanColor.value) });
  }
  return t("status.thinking");
});

const computerThinking = computed(() => !game.winner && game.turn === computerColor.value);

watchEffect(() => {
  document.title = t("app.metaTitle");
});

function flash(key, params) {
  notice.value = { key, params };
  if (noticeTimer) clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { notice.value = null; }, 2600);
}

function isLast(r, c) {
  return game.last && game.last.r === r && game.last.c === c;
}

function isWin(r, c) {
  return game.winLine.some((cell) => cell[0] === r && cell[1] === c);
}

function cellLabel(r, c, cell) {
  const stone = cell === EMPTY ? t("stone.empty") : colorLong(cell);
  return t("board.cellLabel", { row: r, col: c, stone });
}

function clearComputerTimer() {
  if (computerTimer) {
    clearTimeout(computerTimer);
    computerTimer = null;
  }
}

/** One shot for the computer's reply: a single timeout, no polling. */
function maybeComputer() {
  if (game.winner || game.turn !== computerColor.value) return;
  clearComputerTimer();
  computerTimer = setTimeout(() => {
    computerTimer = null;
    if (game.winner || game.turn !== computerColor.value) return;
    const move = pickComputerMove(game);
    if (move) place(game, move.r, move.c);
  }, 280);
}

function onCell(r, c) {
  if (game.winner) return;
  if (game.turn !== humanColor.value) {
    flash("notice.computerThinking");
    return;
  }
  const result = place(game, r, c);
  if (result.ok) maybeComputer();
}

function changeColor(color) {
  if (color === game.humanColor) return;
  clearComputerTimer();
  setHumanColor(game, color);
  copied.value = false;
  maybeComputer();
  flash(color === BLACK ? "color.noticeFirst" : "color.noticeSecond");
}

function changeLevel(event) {
  const next = setLevel(game, event.target.value);
  flash("notice.level", { level: next });
}

function changeLocale(event) {
  setLocale(event.target.value);
}

function restart() {
  clearComputerTimer();
  reset(game);
  maybeComputer();
  flash("notice.restart");
}

function takeBack() {
  clearComputerTimer();
  const result = undo(game);
  if (!result.ok) flash("notice.undoEmpty");
}

async function copyBrief() {
  try {
    await navigator.clipboard.writeText(brief.value);
    copied.value = true;
    if (copiedTimer) clearTimeout(copiedTimer);
    copiedTimer = setTimeout(() => { copied.value = false; }, 2200);
  } catch {
    const el = document.getElementById("ai-brief");
    if (!el) return;
    const range = document.createRange();
    range.selectNodeContents(el);
    const selection = window.getSelection();
    selection?.removeAllRanges();
    selection?.addRange(range);
    flash("notice.copyFallback");
  }
}

/** Minimal operation surface for the AI: it may only move for the human.
 *  The computer side always plays itself; nothing here is documented in the brief. */
function installApi() {
  const api = {
    version: 3,
    state: () => snapshot(game),
    boardText: () => boardText(game),
    play(r, c) {
      if (game.winner) return { ok: false, error: "game over", state: snapshot(game) };
      if (game.turn !== humanColor.value) return { ok: false, error: "not the human turn", state: snapshot(game) };
      const result = place(game, r, c);
      if (result.ok) maybeComputer();
      return { ...result, state: snapshot(game) };
    },
    reset() {
      clearComputerTimer();
      reset(game);
      maybeComputer();
      return snapshot(game);
    },
    setLevel(n) {
      const next = setLevel(game, n);
      flash("notice.level", { level: next });
      return next;
    },
  };
  window.__gomoku = api;
  return api;
}

let apiRef = null;
onMounted(() => {
  apiRef = installApi();
  maybeComputer();
});

onBeforeUnmount(() => {
  clearComputerTimer();
  if (noticeTimer) clearTimeout(noticeTimer);
  if (copiedTimer) clearTimeout(copiedTimer);
  if (window.__gomoku === apiRef) delete window.__gomoku;
});
</script>

<template>
  <div class="page">
    <header class="masthead">
      <div class="eyebrow"><span class="dot" />{{ t("app.eyebrow") }}</div>
      <h1>{{ t("app.title") }}</h1>
      <p class="lede">{{ t("app.lede") }}</p>
    </header>

    <main class="layout">
      <section class="board-panel">
        <div class="board-top">
          <span class="status" :class="{ waiting: computerThinking }">{{ statusText }}</span>
          <div class="tools">
            <label class="pick" :title="t('tools.levelHint')">
              <span>{{ t("tools.level") }}</span>
              <select
                id="level-select"
                name="level"
                :value="game.level"
                :aria-label="t('tools.levelAria', { level: game.level })"
                @change="changeLevel"
              >
                <option v-for="n in LEVEL_MAX" :key="n" :value="n">{{ n }}</option>
              </select>
            </label>
            <label class="pick" :title="t('common.language')">
              <select id="language-select" name="language" :value="locale" :aria-label="t('common.language')" @change="changeLocale">
                <option v-for="item in LOCALES" :key="item.id" :value="item.id">{{ item.label }}</option>
              </select>
            </label>
            <button type="button" class="ghost" @click="takeBack">{{ t("tools.undo") }}</button>
            <button type="button" class="ghost" @click="restart">{{ t("tools.restart") }}</button>
          </div>
        </div>

        <div class="board" role="grid" :aria-label="t('board.label')">
          <div class="board-line head" role="row">
            <span class="axis" />
            <span v-for="c in game.size" :key="`hc-${c}`" class="axis">{{ c - 1 }}</span>
          </div>
          <div v-for="(row, r) in game.grid" :key="`row-${r}`" class="board-line" role="row">
            <span class="axis">{{ r }}</span>
            <button
              v-for="(cell, c) in row"
              :key="`cell-${r}-${c}`"
              type="button"
              class="cell"
              :class="{ last: isLast(r, c), win: isWin(r, c), empty: cell === EMPTY }"
              :data-row="r"
              :data-col="c"
              :aria-label="cellLabel(r, c, cell)"
              :title="`(${r}, ${c})`"
              @click="onCell(r, c)"
            >
              <span v-if="cell !== EMPTY" class="stone" :class="cell === BLACK ? 'black' : 'white'" />
              <span v-if="isLast(r, c)" class="last-dot" />
            </button>
          </div>
        </div>

        <div class="board-foot">
          <div class="colors" role="group" :aria-label="t('color.group')">
            <button
              type="button"
              class="color-btn"
              :class="{ active: game.humanColor === BLACK }"
              @click="changeColor(BLACK)"
            ><span class="stone mini black" />{{ t("color.first") }}</button>
            <button
              type="button"
              class="color-btn"
              :class="{ active: game.humanColor === WHITE }"
              @click="changeColor(WHITE)"
            ><span class="stone mini white" />{{ t("color.second") }}</button>
          </div>
          <span class="turn-legend">
            {{ t("legend.turn", { human: colorShort(humanColor), computer: colorShort(computerColor), level: game.level }) }}
          </span>
        </div>
        <p v-if="notice" class="notice" role="status">{{ t(notice.key, notice.params) }}</p>
      </section>

      <aside class="side">
        <section class="card brief-card">
          <div class="card-head">
            <h2>{{ t("brief.cardTitle") }}</h2>
            <span class="tag">{{ t("brief.tag") }}</span>
          </div>
          <pre id="ai-brief" class="brief">{{ brief }}</pre>
          <div class="brief-actions">
            <button type="button" class="primary" @click="copyBrief">{{ copied ? t("brief.copied") : t("brief.copy") }}</button>
            <span class="muted">{{ t("brief.hint") }}</span>
          </div>
        </section>

        <section class="card">
          <h2>{{ t("steps.title") }}</h2>
          <ol class="steps">
            <li>{{ t("steps.one") }}</li>
            <li>{{ t("steps.two") }}</li>
            <li>{{ t("steps.three") }}</li>
          </ol>
        </section>

        <section class="card">
          <h2>{{ t("rules.title") }}</h2>
          <ul class="steps">
            <li>{{ t("rules.board") }}</li>
            <li>{{ t("rules.win") }}</li>
            <li>{{ t("rules.controls") }}</li>
            <li>{{ t("rules.levels") }}</li>
          </ul>
        </section>
      </aside>
    </main>
  </div>
</template>
