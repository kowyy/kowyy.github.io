// Las plantas de la casa: 320 × 120 píxeles cada una. El texto va en HTML sobre la pared
// (x de 14 a 132), el dibujo a la derecha y el hueco del ascensor en x = 282..313.
// Un proyecto nuevo no necesita dibujo: su habitación sale de sus datos (src/house/rooms.ts).
// Si algún día quiere uno propio, añade una función a SCENES con el nombre de su lámina
// (`plate`) y su pared a src/house/plan.ts.
import { GREY, ORANGE } from "../room/render";
import { cat, clamp01, disc, ease, glow, lamp, line, owl, P, penguin, px, r, raccoon, rng, robot, shadow, table, text, textW, use, type Ctx } from "./kit";
import { render } from "./tracer";
import { FLOOR, FLOOR_H, ROOM_H, SHAFT, type Wall } from "./plan";
import { drawRoom } from "./rooms";
import { OLD, SHELVES, shelfY, STORE_MAX, storeCell, type Item, type Room } from "./stock";

type Scene = (t: number, still: boolean, floor: Floor) => void;
const G = FLOOR; // y del suelo

// ---------- planta base ----------
function shell(w: Wall) {
  r(0, 0, 320, FLOOR_H, P.ink);
  r(6, 0, 274, ROOM_H, w.base);
  // papel pintado muy tenue, para que el texto se lea
  if (w.pattern === "stripes") for (let x = 10; x < 280; x += 16) r(x, 0, 8, ROOM_H, w.alt);
  if (w.pattern === "panels")
    for (let x = 6; x < 280; x += 46) {
      r(x, 0, 1, ROOM_H, w.alt); r(x, 50, 46, 1, w.alt);
      for (const y of [4, 46, 54, 94]) { px(x + 4, y, w.alt); px(x + 42, y, w.alt); }
    }
  if (w.pattern === "bricks")
    for (let y = 0; y < G; y += 8) {
      r(6, y, 274, 1, w.alt);
      for (let x = 6 + ((y / 8) % 2) * 10; x < 280; x += 20) r(x, y, 1, 8, w.alt);
    }
  if (w.pattern === "wood") for (let x = 6; x < 280; x += 14) r(x, 0, 1, ROOM_H, w.alt);
  // zócalo, suelo y forjado
  r(6, G - 6, 274, 6, w.trim);
  r(6, G - 6, 274, 1, w.trimLight);
  r(6, G, 308, 8, P.woodDark);
  r(6, G, 308, 1, P.woodLight);
  for (let x = 20; x < 314; x += 34) r(x, G + 1, 1, 7, "#8a6a42");
  r(0, ROOM_H, 320, FLOOR_H - ROOM_H, "#4b4358");
  r(0, ROOM_H, 320, 1, "#6a6079");
  r(0, FLOOR_H - 1, 320, 1, P.ink);
  for (let x = 3; x < 320; x += 11) px(x, ROOM_H + 2 + ((x * 7) % 4), "#5d546c");
  // muros exteriores
  for (const x of [0, 314]) { r(x, 0, 6, FLOOR_H, "#4b4358"); r(x ? x : 5, 0, 1, FLOOR_H, P.ink); }
  // hueco del ascensor: se ve el fondo y los raíles
  r(SHAFT, 0, 32, FLOOR_H, "#0f0d17");
  for (const x of [SHAFT + 1, SHAFT + 29]) { r(x, 0, 2, FLOOR_H, "#3a3449"); r(x, 0, 1, FLOOR_H, "#575069"); }
  for (let y = 6; y < FLOOR_H; y += 24) r(SHAFT + 3, y, 26, 1, "#211d2e");
  r(SHAFT - 2, 0, 2, ROOM_H, w.trimLight);
  r(SHAFT - 3, 0, 1, ROOM_H, w.alt);
}

// ---------- Journey: el pingüino lleva los archivos del ordenador al móvil ----------
const journey: Scene = (t, still) => {
  const T = still ? 3400 : t % 9000;
  const go = ease(T, 400, 3000), back = ease(T, 4600, 7400);
  const x = 203 + 30 * (go - back);
  const walking = !still && ((T > 400 && T < 3000) || (T > 4600 && T < 7400));
  const atPhone = T > 3000 && T < 7800; // el cambio ya ha llegado al móvil
  const atDesk = T < 3000 || T > 7400;

  // cuadro: una nube tachada
  r(238, 14, 32, 22, P.woodDark); r(239, 15, 30, 20, P.paper);
  r(246, 24, 16, 5, "#9fb8cf"); r(249, 21, 9, 4, "#9fb8cf"); r(252, 19, 4, 3, "#9fb8cf");
  line(245, 31, 262, 18, P.red, 2);

  // escritorio y monitor con la semana
  shadow(136, 66);
  table(136, 66, 78);
  r(140, 24, 56, 44, P.ink); r(141, 25, 54, 42, P.ink2);
  r(142, 26, 52, 40, "#fbf6ea");
  r(142, 26, 8, 40, "#e6dcc8");
  [P.teal, P.grey, P.grey, P.grey].forEach((col, i) => r(144, 29 + i * 6, 4, 3, col));
  r(153, 29, 14, 2, P.ink2); r(186, 29, 5, 2, P.teal);
  for (let i = 0; i < 5; i++) r(152 + i * 8, 34, 1, 31, "#e2d8c3");
  for (let j = 0; j < 4; j++) r(152, 34 + j * 8, 41, 1, "#e2d8c3");
  const blocks: [number, number, number, string][] = [[0, 36, 7, P.blue], [1, 43, 10, P.teal], [2, 36, 5, P.yellow], [3, 48, 12, P.pink], [4, 40, 6, P.blue], [0, 52, 9, P.green], [2, 50, 8, P.teal]];
  blocks.forEach(([d, y, h, col]) => { r(153 + d * 8, y, 7, h, col); r(153 + d * 8, y, 1, h, "rgba(0,0,0,.22)"); });
  if (atDesk) { r(185, 53, 7, 8, P.lamp); r(185, 53, 1, 8, "#c2611f"); }
  r(152, 38 + Math.floor((still ? 9000 : t) / 1500) % 24, 41, 1, P.red);
  r(164, 68, 8, 6, P.ink2); r(158, 74, 20, 4, P.ink); r(158, 74, 20, 1, P.greyDark);
  r(181, 73, 6, 5, P.red); r(187, 74, 2, 3, P.redDark); // taza

  // peana con el móvil
  shadow(247, 28);
  r(248, 84, 26, G - 84, P.woodDark); r(248, 84, 26, 1, P.woodLight); r(248, 85, 26, 2, P.wood); r(251, 90, 20, 10, "#a37f4d"); r(260, 94, 2, 2, P.ink2);
  r(249, 42, 24, 42, P.ink); r(250, 41, 22, 44, P.ink); r(251, 44, 20, 37, "#fbf6ea");
  r(258, 42, 6, 1, P.greyDark);
  r(253, 46, 9, 2, P.ink2);
  [0, 1, 2].forEach((i) => {
    const on = i === 0 || (i === 1 && atPhone);
    disc(255 + i * 6, 53, 2, on ? P.teal : "#d9cfba");
    if (on) { px(254 + i * 6, 53, P.paper); px(255 + i * 6, 54, P.paper); px(256 + i * 6, 52, P.paper); }
  });
  [0, 1, 2, 3].forEach((i) => { r(253, 59 + i * 5, 16, 4, i === 1 && atPhone ? P.lamp : "#e6dcc8"); r(255, 60 + i * 5, [8, 10, 6, 9][i], 1, P.greyDark); });

  // archivo recién llegado
  if (!still && T > 3000 && T < 3700) r(248, 40, 26, 46, `rgba(255,240,200,${0.5 - (T - 3000) / 1400})`);
  shadow(x + 1, 12);
  penguin(x, G - 18, walking ? Math.floor(t / 140) % 2 : 0, T < 3000 ? "#c2611f" : T > 4000 && T < 7600 ? P.tealDark : null, back > 0 && back < 1);
  lamp(218, 10, true);
  glow(218, 19, G - 18, 46);
};

// ---------- Cifrado: la cámara acorazada valida un 10 falso ----------
const vault: Scene = (t, still) => {
  const T = still ? 5200 : t % 11000;
  const walk = ease(T, 600, 4200), leave = ease(T, 7600, 9800);
  const ok = T > 4700 && T < 8200;

  // certificados
  for (const [x, col] of [[140, P.red], [164, P.teal]] as const) {
    r(x, 18, 20, 26, P.woodDark); r(x + 1, 19, 18, 24, P.paper);
    r(x + 4, 23, 12, 1, P.greyDark); r(x + 4, 26, 9, 1, P.grey); r(x + 4, 29, 11, 1, P.grey);
    r(x + 11, 33, 5, 7, col); r(x + 10, 34, 7, 5, col); r(x + 12, 35, 3, 3, P.paper); r(x + 13, 36, 1, 1, col); r(x + 4, 37, 4, 1, P.grey);
  }

  // puerta
  const cx = 234, cy = 54;
  r(190, 8, 88, G - 8, "#57646a"); r(190, 8, 88, 1, "#8c9aa0"); r(190, 8, 1, G - 8, "#8c9aa0"); r(277, 8, 1, G - 8, "#2c363b");
  for (let x = 195; x < 276; x += 14) for (const y of [12, 98]) { r(x, y, 2, 2, "#9fb0b5"); px(x + 1, y + 1, "#2c363b"); }
  disc(cx, cy, 40, "#2c363b"); disc(cx, cy, 38, "#93a3a8"); disc(cx + 1, cy + 1, 36, "#76868c"); disc(cx, cy, 31, "#4c595f"); disc(cx, cy, 30, "#829297");
  for (let i = 0; i < 12; i++) {
    const a = (i * Math.PI) / 6;
    disc(cx + Math.round(Math.cos(a) * 34), cy + Math.round(Math.sin(a) * 34), 1, "#c9d5d7");
  }
  // brillo diagonal del acero
  for (let i = 0; i < 26; i++) { r(cx - 26 + i, cy + 6 - i, 4, 1, "#97a7ab"); r(cx - 18 + i, cy + 10 - i, 2, 1, "#97a7ab"); }
  // volante: gira cuando la nota se da por buena
  const spin = ok ? ease(T, 4900, 7000) * Math.PI * 1.5 : 0;
  disc(cx, cy, 15, "#5c4a2a"); disc(cx, cy, 14, "#d8a94a"); disc(cx, cy, 11, "#6b7b81");
  for (let i = 0; i < 5; i++) {
    const a = spin + (i * Math.PI * 2) / 5;
    line(cx, cy, cx + Math.cos(a) * 17, cy + Math.sin(a) * 17, "#d8a94a", 2);
    disc(cx + Math.round(Math.cos(a) * 18), cy + Math.round(Math.sin(a) * 18), 2, "#f0c869");
  }
  disc(cx, cy, 4, "#8a6a2c"); disc(cx, cy, 3, "#f0c869");

  // lector: mira la firma y da el visto bueno
  r(166, 56, 20, 26, P.ink); r(167, 57, 18, 24, P.ink2);
  r(169, 59, 14, 9, ok ? "#1d4a35" : "#4a1f24");
  text(ok ? 172 : 171, 61, ok ? "OK" : "-,-", ok ? "#7fe0a0" : "#f08a7c");
  disc(171, 75, 1, ok ? "#24402f" : P.red); disc(180, 75, 1, ok ? "#62d68b" : "#24402f");
  if (ok) glow(176, 58, 24, 14, 0.04);

  // el mapache y su 10
  const x = 140 + 30 * walk - 34 * leave;
  const moving = !still && ((T > 600 && T < 4200) || (T > 7600 && T < 9800));
  const hop = !still && ok && T < 6400 && Math.floor(t / 180) % 2 ? 2 : 0;
  shadow(x + 1, 16);
  raccoon(x, G - hop, moving ? Math.floor(t / 170) % 2 : 0, leave > 0);
  if (leave === 0) {
    // el papel, sujeto con las dos manos
    r(x + 13, G - 13 - hop, 13, 11, P.paper); r(x + 13, G - 3 - hop, 13, 1, "#d8ccb0"); r(x + 13, G - 13 - hop, 1, 11, "#d8ccb0");
    text(x + 17, G - 10 - hop, "10", P.red);
    r(x + 10, G - 7 - hop, 5, 3, "#2a2430"); r(x + 10, G - 6 - hop, 4, 1, "#453c4e");
  }
  lamp(176, 4, true);
  glow(176, 13, G - 12, 40);
};

// ---------- Llamadas al sistema: la ventanilla del kernel ----------
const CALLS = ["WRITE", "LSTAT", "READ", "LSTAT"];
const kernel: Scene = (t, still) => {
  const T = still ? 2600 : t % 6000, turn = still ? 0 : Math.floor(t / 6000);
  const swap = ease(T, 5200, 6000);
  const give = ease(T, 1500, 2300), take = ease(T, 3700, 4500);
  const stamp = !still && T > 2700 && T < 3500 ? Math.floor(T / 200) % 2 : 0;

  // archivadores, por detrás del mostrador
  for (let k = 0; k < 2; k++) {
    const x = 242 + k * 18;
    r(x, 36, 17, G - 36, "#59657f"); r(x, 36, 17, 1, "#8a97b3"); r(x + 16, 36, 1, G - 36, "#39435a");
    for (let i = 0; i < 5; i++) {
      const open = T > 2500 && T < 3600 && (turn + k * 3) % 5 === i && k === turn % 2 ? 3 : 0;
      r(x + 1 - open, 38 + i * 13, 14, 12, open ? "#7f8cab" : "#6a7795"); r(x + 1 - open, 38 + i * 13, 14, 1, "#94a1c0");
      r(x + 5 - open, 43 + i * 13, 6, 2, "#d8a94a"); r(x + 3 - open, 47 + i * 13, 10, 1, "#4c5872");
      if (open) r(x + 2 - open, 36 + i * 13, 11, 2, P.paper);
    }
  }
  r(246, 26, 10, 10, P.red); r(246, 26, 10, 1, "#f18b60"); r(248, 24, 6, 2, P.ink2); // caja encima
  r(263, 30, 11, 6, P.wood); r(263, 30, 11, 1, P.woodLight);

  // muro de la frontera y ventanilla
  r(202, 0, 40, 36, "#2a2140"); r(202, 0, 1, 36, "#554877");
  for (let i = 0; i < 10; i++) { r(202 + i * 4, 32, 2, 4, P.yellow); r(204 + i * 4, 32, 2, 4, P.ink); }
  r(206, 12, 32, 13, P.ink); r(207, 13, 30, 11, "#3f2f6a"); text(222 - Math.floor(textW("KERNEL") / 2), 16, "KERNEL", P.lampLight);
  r(202, 36, 40, 34, "#453867"); r(202, 36, 2, 34, "#6a5b92");
  // sello, búho y mostrador
  owl(214, 50, !still && t % 3700 > 3560);
  r(202, 70, 42, 4, P.wood); r(202, 70, 42, 1, P.woodLight); r(200, 70, 2, 4, P.woodLight);
  r(203, 74, 39, G - 74, "#6b4a34"); r(203, 74, 1, G - 74, "#8f6747");
  for (let x = 212; x < 242; x += 10) r(x, 76, 1, G - 78, "#573a28");
  r(231, 62 - 2 + stamp * 5, 5, 3, P.redDark); r(232, 57 + stamp * 5, 3, 4, P.red);
  // barrotes
  for (const x of [206, 238]) r(x, 36, 1, 34, "#a99ccc");

  // cola de programas: el mapache y el pingüino
  const spot = (k: number) => ((turn + k) % 2 === 0 ? 178 - 24 * swap : 154 + 24 * swap);
  const step = swap > 0 && swap < 1 ? Math.floor(t / 120) % 2 : 0;
  shadow(spot(0) + 1, 16); shadow(spot(1) + 1, 14);
  raccoon(spot(0), G, step);
  penguin(spot(1) + 1, G - 18, step, null, false);

  // la petición: bocadillo, papel que cruza y papel que vuelve
  if (T > 400 && T < 2300) {
    const s = CALLS[turn % 4], w = textW(s) + 6;
    r(190 - w, 54, w, 11, P.paper); r(191 - w, 53, w - 2, 13, P.paper); r(184, 66, 3, 2, P.paper); px(185, 68, P.paper);
    text(193 - w, 57, s, P.blueDark);
  }
  if (T > 1500 && T < 4500) {
    const x = 190 + 32 * (give - take), y = 74 - 9 * Math.sin((Math.PI * (give - take)) / 2);
    r(x, y, 9, 5, P.paper); r(x + 2, y + 2, 5, 1, T > 2900 ? P.red : P.grey);
  }
  if (T > 4400 && T < 5300) { r(182, 58, 11, 9, P.paper); text(186, 60, "0", P.greenDark); r(185, 67, 2, 2, P.paper); }
  lamp(170, 8, true);
  glow(170, 17, G - 16, 44);
};

// ---------- Paralelismo: cuatro pintores se reparten las filas del mural ----------
const MW = 116, MH = 64, MX = 148, MY = 14, N = 4, STEP = 4, HOLD = 5200, SPAN = 15000;
let mural: { cv: HTMLCanvasElement; jobs: { a: number; b: number; who: number }[]; end: number } | null = null;
function plan() {
  if (mural) return mural;
  const { data, cost } = render(MW, MH);
  const cv = document.createElement("canvas");
  cv.width = MW; cv.height = MH;
  cv.getContext("2d")!.putImageData(new ImageData(data, MW, MH), 0, 0);
  // Reparto dinámico: quien termina coge el siguiente grupo de filas. Las filas con
  // más rebotes tardan más, así que no todos pintan las mismas.
  const free = Array(N).fill(0), jobs: { a: number; b: number; who: number }[] = [];
  for (let j = 0; j < MH; j += STEP) {
    const who = free.indexOf(Math.min(...free));
    const a = free[who], b = a + cost.slice(j, j + STEP).reduce((s, v) => s + v, 0);
    jobs.push({ a, b, who });
    free[who] = b + 90;
  }
  return (mural = { cv, jobs, end: Math.max(...free) });
}
/** Calcula el mural por adelantado: son unos 50 ms que, si no, se notan al llegar a él. */
export const prepare = () => { plan(); };
const TEAM = [P.teal, P.yellow, P.pink, P.blue];
function painter(x: number, y: number, col: string, t: number, busy: boolean) {
  const arm = busy ? Math.floor(t / 130) % 2 : 0;
  r(x + 4, MY - 4, 1, y - MY + 4, "rgba(26,22,38,.55)");
  r(x, y, 10, 9, P.ink); r(x + 1, y + 1, 8, 7, col); r(x + 1, y + 1, 8, 1, P.paper);
  r(x + 2, y + 3, 6, 3, P.ink); px(x + 3, y + 4, P.lampLight); px(x + 6, y + 4, P.lampLight);
  r(x + 2, y + 9, 2, 2, P.ink); r(x + 6, y + 9, 2, 2, P.ink);
  r(x - 4, y + 3 + arm * 2, 5, 2, P.woodDark); r(x - 6, y + 2 + arm * 2, 3, 4, P.cream);
}
const cores: Scene = (t, still) => {
  const { cv, jobs, end } = plan();
  const T = still ? SPAN : (t + 3500) % (SPAN + HOLD), now = (T / SPAN) * end;
  // marco y lienzo con la cuadrícula
  r(MX - 5, MY - 6, MW + 10, MH + 11, "#5b3a2a"); r(MX - 5, MY - 6, MW + 10, 1, "#a87450"); r(MX - 3, MY - 3, MW + 6, MH + 6, P.ink);
  r(MX, MY, MW, MH, "#efe3c8");
  for (let y = STEP; y < MH; y += STEP) r(MX, MY + y, MW, 1, "#dfd0b0");
  const at: ({ x: number; y: number } | null)[] = Array(N).fill(null);
  jobs.forEach((job, i) => {
    const k = clamp01((now - job.a) / (job.b - job.a));
    if (!k) return;
    const w = Math.floor(k * MW);
    if (w) ctx.drawImage(cv, 0, i * STEP, w, STEP, MX, MY + i * STEP, w, STEP);
    if (k < 1 || !at[job.who]) at[job.who] = { x: MX + w + 4, y: MY + i * STEP - 3 };
    if (k === 1 && now > job.b) at[job.who] = { x: MX + MW + 4, y: MY + i * STEP - 3 };
  });
  // mientras se trabaja, colgados; al acabar, en fila mirando el resultado
  const done = T >= SPAN;
  const down = done ? (still ? 1 : ease(T, SPAN, SPAN + 700)) : 0;
  for (let i = 0; i < N; i++) {
    const p = at[i] ?? { x: MX - 2, y: MY + i * STEP };
    const home = { x: 160 + i * 26, y: G - 11 };
    if (down) {
      const x = p.x + (home.x - p.x) * down, y = p.y + (home.y - p.y) * down;
      r(x, y, 10, 9, P.ink); r(x + 1, y + 1, 8, 7, TEAM[i]); r(x + 1, y + 1, 8, 1, P.paper);
      r(x + 2, y + 3, 6, 3, P.ink); px(x + 3, y + 4, P.lampLight); px(x + 6, y + 4, P.lampLight);
      r(x + 2, y + 9, 2, 2, P.ink); r(x + 6, y + 9, 2, 2, P.ink);
    } else painter(Math.min(p.x, 266), p.y, TEAM[i], t + i * 60, true);
    // cubos de pintura
    const bx = 172 + i * 26;
    r(bx, G - 7, 8, 7, P.greyDark); r(bx, G - 7, 1, 7, P.grey); r(bx, G - 8, 8, 2, TEAM[i]); r(bx + 5, G - 6, 2, 3, TEAM[i]);
  }
  // barra del andamio
  r(140, MY - 8, 136, 2, P.grey); r(140, MY - 8, 136, 1, "#c9c6d2");
  glow(206, 2, G, 70, 0.028);
};

// ---------- Apuntes: la biblioteca, con los gatos ----------
const library: Scene = (t, still, floor) => {
  const rand = rng(12);
  r(138, 10, 78, G - 10, "#7a5836"); r(138, 10, 78, 2, P.woodLight); r(138, 10, 2, G - 10, P.wood); r(214, 10, 2, G - 10, "#5b3f26");
  // Los libros de color son los apuntes publicados; los apagados, sitio para los que vengan
  const own = floor.items ?? [];
  for (let s = 0; s < SHELVES; s++) {
    const y = shelfY(s);
    r(140, y, 74, 19, "#3d2a20"); r(138, y + 19, 78, 3, P.wood); r(138, y + 19, 78, 1, P.woodLight);
    const taken = own.filter((b) => b.y + b.h === y + 19).reduce((m, b) => Math.max(m, b.x + b.w), 142);
    for (let x = taken; x < 210; ) {
      const w = 3 + ((rand() * 4) | 0), h = 11 + ((rand() * 7) | 0), col = OLD[(rand() * OLD.length) | 0];
      if (rand() > 0.12) { r(x, y + 19 - h, w, h, col); r(x, y + 19 - h, 1, h, "rgba(255,255,255,.1)"); r(x + w - 1, y + 19 - h, 1, h, "rgba(0,0,0,.25)"); }
      x += w;
    }
  }
  own.forEach((b, i) => {
    const up = floor.hot === i ? 3 : 0, y = b.y - up;
    r(b.x, y, b.w, b.h, b.col); r(b.x, y, 1, b.h, "rgba(255,255,255,.3)"); r(b.x + b.w - 1, y, 1, b.h, "rgba(0,0,0,.28)");
    r(b.x + 1, y + 2, b.w - 2, 1, P.cream); r(b.x + 1, y + b.h - 3, b.w - 2, 1, P.cream);
    if (up) r(b.x, y - 1, b.w, 1, P.lampLight);
  });
  // escalera de biblioteca, colgada del estante de arriba
  for (const x of [193, 206]) { r(x, 8, 2, G - 8, P.woodLight); r(x + 2, 8, 1, G - 8, "#4a3222"); }
  for (let i = 0; i < 9; i++) { r(195, 16 + i * 10, 11, 2, P.wood); r(195, 18 + i * 10, 11, 1, "#4a3222"); }

  // televisor con sus subpíxeles
  shadow(230, 44); table(230, 44, 80);
  r(234, 48, 36, 32, P.ink); r(235, 49, 34, 30, "#8a5a3c"); r(235, 49, 34, 1, "#b87d55");
  r(237, 51, 24, 25, P.ink); r(263, 53, 4, 4, P.ink2); r(264, 54, 2, 2, P.lampLight); r(263, 60, 4, 1, P.ink2); r(263, 63, 4, 1, P.ink2); r(263, 66, 4, 1, P.ink2);
  line(252, 48, 244, 38, P.grey); line(253, 48, 262, 36, P.grey);
  const scan = still ? 99 : Math.floor(t / 90) % 34;
  for (let j = 0; j < 7; j++)
    for (let i = 0; i < 7; i++) {
      const sun = (i - 3) ** 2 + (j - 3.4) ** 2 < 6.5;
      const v = sun ? [255, 162, 66] : j > 4 ? [58, 66, 137] : [150 - j * 6, 80 + j * 6, 150];
      const f = Math.abs(scan - j * 4) < 3 ? 1 : 0.78;
      v.forEach((q, k) => r(239 + i * 3 + k, 53 + j * 3, 1, 2, `rgb(${[0, 1, 2].map((z) => Math.min(255, Math.round((z === k ? q * 1.25 : q * 0.42) * f))).join(" ")})`));
    }
  // globo y alfombra con los dos gatos
  r(222, G, 54, 5, P.redDark); r(224, G + 1, 50, 3, P.red); for (let x = 227; x < 272; x += 7) r(x, G + 2, 3, 1, P.yellow);
  cat(218, G - 10, GREY, still ? 0 : t, true);
  cat(245, G - 9, ORANGE, still ? 0 : t + 600, false);
  lamp(224, 12, true);
  glow(224, 21, G - 20, 50);
};

// ---------- Almacén: una caja por cada proyecto que no tiene planta ----------
const store: Scene = (t, still, floor) => {
  const own = floor.items ?? [], rand = rng(41);
  // estantería metálica
  for (const x of [138, 206, 274]) { r(x, 8, 3, G - 8, "#7583a6"); r(x, 8, 1, G - 8, "#9aa8ca"); for (let y = 12; y < G - 4; y += 5) px(x + 1, y, "#3d4560"); }
  for (let s = 0; s < SHELVES; s++) {
    const y = shelfY(s);
    r(141, y - 1, 133, 20, "#262a3a");
    r(206, y - 1, 3, 20, "#7583a6"); r(206, y - 1, 1, 20, "#9aa8ca");
    r(138, y + 19, 139, 3, P.lamp); r(138, y + 19, 139, 1, P.lampLight); r(138, y + 21, 139, 1, "#a8541f");
  }
  // huecos: trastos hasta que llegue una caja
  for (let i = 0; i < STORE_MAX; i++) {
    const { x, floor: y } = storeCell(i), k = (rand() * 5) | 0;
    if (i < own.length) continue;
    if (k === 0) { r(x + 3, y - 8, 9, 8, "#4a5069"); r(x + 3, y - 9, 9, 2, "#5f6786"); }
    if (k === 1) for (const q of [0, 4, 8]) { r(x + 3 + q, y - 13 + q / 2, 3, 13 - q / 2, "#565c78"); r(x + 3 + q, y - 13 + q / 2, 3, 1, "#7a819f"); }
    if (k === 2) { r(x + 2, y - 3, 14, 3, "#444a62"); r(x + 4, y - 6, 11, 3, "#565c78"); }
  }
  own.forEach((b, i) => {
    const hot = floor.hot === i, x = b.x, y = b.y - (hot ? 2 : 0);
    if (hot) r(x - 1, y - 1, b.w + 2, b.h + 2, P.lampLight);
    r(x, y, b.w, b.h, "#c08e58"); r(x, y, b.w, 1, "#e0b27c"); r(x + b.w - 1, y, 1, b.h, "#8f6539"); r(x, y + b.h - 1, b.w, 1, "#8f6539");
    r(x + 1, y + 1, b.w - 2, 3, b.col);
    r(x + 2, y + b.h - 8, b.w - 4, 7, P.paper);
    text(x + Math.round((b.w - textW(b.tag)) / 2), y + b.h - 7, b.tag, P.ink2);
  });
  // carretilla de reparto
  const T = still ? 2000 : t % 16000, right = T < 8000;
  const x = 150 + 92 * (ease(T, 600, 7000) - ease(T, 8600, 15000)), roll = !still && ((T > 600 && T < 7000) || (T > 8600 && T < 15000));
  shadow(x, 24);
  const bx = right ? x + 12 : x - 2;
  r(bx, G - 3, 14, 1, P.grey); r(bx + 2, G - 13, 10, 10, "#c08e58"); r(bx + 2, G - 13, 10, 1, "#e0b27c"); r(bx + 6, G - 13, 2, 10, P.teal);
  robot(x + 1, G - 13, P.yellow, roll ? Math.floor(t / 150) % 2 : 0);
  lamp(206, 0, true);
  glow(206, 9, G - 8, 64);
};

const SCENES: Record<string, Scene> = { sync: journey, seal: vault, syscalls: kernel, rows: cores, notes: library, store };

/** Lo que hay que saber de una planta para dibujarla (lo prepara src/house/stock.ts al compilar). */
export interface Floor { id: string; wall: Wall; items?: Item[]; room?: Room; hot?: number }

let ctx: Ctx;
/** Dibuja una planta. `lit`: 0 a oscuras, 1 encendida. */
export function drawFloor(c: Ctx, floor: Floor, t: number, lit: number, still: boolean) {
  ctx = c;
  use(c);
  shell(floor.wall);
  const scene = SCENES[floor.id];
  if (scene) scene(t, still, floor);
  else if (floor.room) drawRoom(c, floor.room, t, still);
  if (lit < 1) r(6, 0, 274, ROOM_H, `rgba(16,12,28,${(0.66 * (1 - lit)).toFixed(2)})`);
}
