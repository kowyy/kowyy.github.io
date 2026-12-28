// El fondo: bajo el foso del ascensor, una galería donde se sigue excavando. También la tierra
// que rodea la casa. En el lienzo, `ox` es la x en la que empieza la casa de 320.
import { clamp01, disc, ease, layer, line, P, px, r, raccoon, rng, use, type Ctx } from "./kit";
import { dither, grain, type Tones } from "./landscape";
import { SHAFT } from "./plan";
import { soilOf } from "./sky";

/** Alto mínimo del dibujo; la vista reserva el mismo hueco (`.deep`) */
export const DEEP_H = 88;
const FLOOR = 74, LEFT = 156, BEAM = 35;
const ROCK = ["#1d141c", "#2b1d23", "#3f2a2a", "#583b32", "#74503d"];
const WOOD: Tones = ["#4a2f22", "#6f4830", "#94653f", "#bd8a57"];
const STEEL: Tones = ["#2f2b3c", "#4e4960", "#767189", "#a9a5ba"];
const GEMS: Tones[] = [["#1d5a5c", "#2f8f8a", "#5cc9bb", "#c9f7ea"], ["#6b2f58", "#a84f82", "#e08aa8", "#ffdbe4"], ["#8a5a1e", "#c98a2e", "#f0c15a", "#fff0b8"]];
const LAMPS = [203, 252, 346, 394];

/** Techo de la galería: roca irregular que se cierra en arco por la izquierda */
const roof = (u: number) => {
  const rough = 31 + Math.sin(u * 0.13) * 1.6 + Math.sin(u * 0.31 + 2) * 1.2 + grain(u >> 2, 1, 40) * 2;
  const k = clamp01((u - LEFT) / 20);
  return Math.round(rough + (1 - Math.sqrt(1 - (1 - k) ** 2)) * 36);
};

/** Prisma de cristal: cara clara, cara oscura, canto brillante y punta. `lean` lo inclina. */
function crystal(x: number, y: number, h: number, w: number, lean: number, T: Tones, dir = -1) {
  for (let j = 0; j < h; j++) {
    const tip = h - j, half = Math.min(w / 2, tip * 0.6), cx = x + lean * j;
    const a = Math.round(cx - half), b = Math.max(a + 1, Math.round(cx + half)), yy = y + dir * j;
    for (let i = a; i < b; i++) px(i, yy, i === a ? T[3] : i < a + (b - a) * 0.5 ? T[2] : i === b - 1 ? T[0] : T[1]);
  }
}

function gallery(w: number, h: number, ox: number, dark: boolean) {
  const S = soilOf(dark), X = (u: number) => ox + u, end = w - ox;

  // foso del ascensor, con su muelle
  const pit = X(SHAFT);
  r(pit - 5, 0, 43, 23, "#4b4358"); for (let y = 4; y < 22; y += 5) { r(pit - 5, y, 5, 1, "#3d3649"); r(pit + 32, y, 6, 1, "#3d3649"); }
  r(pit - 5, 22, 43, 1, "#332c40"); r(pit, 0, 32, 18, "#0f0d17"); r(pit, 17, 32, 1, "#2a2536");
  for (const k of [1, 29]) { r(pit + k, 0, 2, 18, "#3a3449"); r(pit + k, 0, 1, 18, "#575069"); }
  r(pit + 8, 15, 14, 2, STEEL[1]); r(pit + 8, 15, 14, 1, STEEL[2]);
  for (let i = 0; i < 4; i++) { r(pit + 11, 5 + i * 3, 9, 1, STEEL[3]); r(pit + 10 + (i % 2), 6 + i * 3, 9, 1, STEEL[1]); }
  r(pit + 9, 2, 13, 2, P.redDark); r(pit + 9, 2, 13, 1, P.red);

  // hueco excavado: la roca se aclara al acercarse a los faroles
  for (let u = LEFT; u < end; u++) {
    const top = roof(u), x = X(u);
    r(x, top - 2, 1, 2, S.soilTop); px(x, top - 3, grain(u, 2, 41) > 0.5 ? S.soilTop : S.soilDark);
    for (let y = top; y < FLOOR; y++) {
      const d = Math.min(...LAMPS.map((l) => Math.hypot(u - l, (y - 46) * 1.1)));
      // losas: cada trozo de pared recibe la luz un poco distinta
      const slab = grain((u + (y >> 2) * 3) >> 3, y >> 2, 42), v = 4.1 - d / 9.5 + (slab - 0.5) * 1.5 - (y - top < 4 ? (4 - y + top) * 0.5 : 0);
      const n = Math.floor(v);
      let tone = Math.max(0, Math.min(4, n + (dither(u, y, v - n) ? 1 : 0)));
      const q = (u + (y >> 2) * 3) & 7;
      if (tone > 1 && ((y & 3) === 3 || q === 0) && slab > 0.3) tone--;
      px(x, y, ROCK[tone]);
    }
  }
  // cantos que asoman por el borde
  for (let u = LEFT + 6; u < end; u += 9) {
    const g = grain(u, 3, 43), y = roof(u) - 1, n = 3 + Math.floor(g * 4);
    if (g < 0.35 || (u > SHAFT - 8 && u < SHAFT + 40)) continue;
    r(X(u), y - 1, n, 2, S.stone[0]); r(X(u) + 1, y - 2, n - 2, 1, S.stone[1]); r(X(u) + (n >> 1), y - 1, n - (n >> 1), 1, S.stone[1]); r(X(u) + 1, y + 1, n - 2, 1, S.stone[0]); r(X(u), y + 1, 1, 1, ROCK[0]); r(X(u) + 1, y + 2, n - 2, 1, ROCK[0]);
  }

  // suelo de grava
  r(X(LEFT + 2), FLOOR, end - LEFT, 3, ROCK[2]); r(X(LEFT + 1), FLOOR, end - LEFT, 1, ROCK[4]);
  for (let u = LEFT + 3; u < end; u++) { const g = grain(u, 4, 44); px(X(u), FLOOR + 1 + (g > 0.5 ? 1 : 0), g > 0.75 ? ROCK[4] : g < 0.3 ? ROCK[1] : ROCK[3]); if (g > 0.6) px(X(u), FLOOR + 3, ROCK[1]); }

  // entibado: viga corrida, puntales y tornapuntas
  for (let u = 180; u < end; u += 48) {
    const x = X(u);
    r(x, BEAM + 4, 5, FLOOR - BEAM - 4, WOOD[1]); r(x + 1, BEAM + 4, 2, FLOOR - BEAM - 4, WOOD[2]); r(x + 4, BEAM + 4, 1, FLOOR - BEAM - 4, WOOD[0]);
    for (let y = BEAM + 9; y < FLOOR - 3; y += 7) r(x + 1 + ((y >> 1) & 1), y, 1, 3, WOOD[1]);
    r(x - 1, FLOOR - 2, 7, 2, STEEL[1]); r(x - 1, FLOOR - 2, 7, 1, STEEL[2]);
    for (let i = 0; i < 7; i++) { r(x + 5 + i, BEAM + 10 - i, 2, 2, WOOD[1]); px(x + 5 + i, BEAM + 10 - i, WOOD[2]); r(x - 2 - i, BEAM + 10 - i, 2, 2, WOOD[1]); px(x - 2 - i, BEAM + 10 - i, WOOD[2]); }
  }
  r(X(173), BEAM, end - 173, 4, WOOD[1]); r(X(173), BEAM, end - 173, 1, WOOD[3]); r(X(173), BEAM + 3, end - 173, 1, WOOD[0]); r(X(173), BEAM, 1, 4, WOOD[2]);
  for (let u = 178; u < end; u += 11) r(X(u), BEAM + 1 + (u & 1), 6, 1, WOOD[2]);
  for (let u = 182; u < end; u += 48) { px(X(u), BEAM + 1, STEEL[3]); px(X(u), BEAM + 2, STEEL[0]); }

  // trampilla y escalera hasta el foso
  const lx = X(302);
  r(lx - 1, 18, 11, roof(306) - 16, "#0f0d17");
  for (const k of [0, 8]) { r(lx + k, 14, 2, FLOOR - 14, WOOD[2]); r(lx + k, 14, 1, FLOOR - 14, WOOD[3]); }
  for (let y = 18; y < FLOOR - 1; y += 5) { r(lx + 2, y, 6, 1, WOOD[3]); r(lx + 2, y + 1, 6, 1, WOOD[0]); }

  // barril, detrás de la vía
  const b = X(328);
  r(b, FLOOR - 15, 12, 15, WOOD[1]); r(b - 1, FLOOR - 12, 14, 9, WOOD[1]); r(b + 2, FLOOR - 15, 2, 15, WOOD[2]); r(b + 7, FLOOR - 15, 2, 15, WOOD[2]); r(b + 11, FLOOR - 13, 1, 11, WOOD[0]);
  for (const y of [13, 5]) { r(b - 1, FLOOR - y, 14, 2, STEEL[1]); r(b - 1, FLOOR - y, 14, 1, STEEL[2]); } r(b, FLOOR - 15, 12, 1, WOOD[3]);

  // vía, con su tope
  for (let u = 186; u < end; u += 7) { r(X(u), FLOOR - 1, 4, 2, WOOD[1]); r(X(u), FLOOR - 1, 4, 1, WOOD[2]); }
  r(X(184), FLOOR - 2, end - 184, 1, STEEL[3]); r(X(184), FLOOR - 1, end - 184, 1, STEEL[0]);
  for (let u = 186; u < end; u += 7) r(X(u) + 1, FLOOR - 1, 2, 1, STEEL[1]);

  // veta de cristales al fondo del tajo
  const v = X(LEFT);
  crystal(v + 15, FLOOR, 15, 6, 0.12, GEMS[0]); crystal(v + 8, FLOOR, 9, 5, -0.18, GEMS[0]); crystal(v + 21, FLOOR, 8, 5, 0.35, GEMS[1]); crystal(v + 12, FLOOR + 1, 6, 4, -0.1, GEMS[1]);
  crystal(v + 13, roof(LEFT + 13) - 1, 9, 5, 0.25, GEMS[0], 1); crystal(v + 19, roof(LEFT + 19) - 1, 6, 4, 0.1, GEMS[1], 1);

  // pico apoyado en el puntal
  line(X(196), FLOOR - 3, X(188), FLOOR - 19, WOOD[2]); line(X(197), FLOOR - 3, X(189), FLOOR - 19, WOOD[0]);
  for (const [i, y] of [[-6, 3], [-5, 2], [-4, 1], [-3, 1], [-2, 0], [-1, 0], [0, 0], [1, 0], [2, 1], [3, 1], [4, 2], [5, 3], [5, 4]]) { r(X(188) + i, FLOOR - 21 + y, 1, 2, STEEL[2]); px(X(188) + i, FLOOR - 21 + y, STEEL[3]); }

  // cadena de cada farol
  for (const l of LAMPS) if (l < end) { r(X(l), BEAM + 4, 1, 4, STEEL[0]); r(X(l) - 2, BEAM + 8, 5, 1, STEEL[1]); r(X(l) - 3, BEAM + 9, 7, 1, STEEL[2]); r(X(l) - 3, BEAM + 15, 7, 1, STEEL[1]); r(X(l) - 3, BEAM + 10, 1, 5, STEEL[1]); r(X(l) + 3, BEAM + 10, 1, 5, STEEL[1]); }

  // al pie, la roca dura del final de la página
  if (w >= 200) for (let x = 0; x < w; x++) {
    const n = 2 + Math.round(grain((x - ox) >> 3, 5, 45) * 3 + grain((x - ox) >> 1, 6, 45));
    r(x, h - n - 1, 1, 1, S.soilTop); r(x, h - n, 1, n, "#1a1626"); if (grain((x - ox) >> 1, 7, 45) > 0.5) px(x, h - n, "#332b43");
  }
}

/** Vagoneta cargada de mineral */
function cart(x: number, y: number, roll: number) {
  // carga
  for (let i = 0; i < 9; i++) { const g = grain(i, 1, 50), k = GEMS[Math.floor(grain(i, 2, 50) * 3)]; crystal(x + 5 + i * 2, y - 13, 3 + Math.round(g * 3 + 3 - Math.abs(i - 4) * 0.7), 4, (i - 4) * 0.09, k); }
  // caja de chapa, más ancha por arriba
  for (let j = 0; j < 10; j++) { const q = Math.floor(j / 4); r(x + q, y - 13 + j, 26 - q * 2, 1, STEEL[1]); px(x + q, y - 13 + j, STEEL[2]); px(x + 25 - q, y - 13 + j, STEEL[0]); }
  r(x - 1, y - 14, 28, 2, STEEL[2]); r(x - 1, y - 14, 28, 1, STEEL[3]); r(x + 2, y - 4, 22, 1, STEEL[0]);
  for (const k of [6, 19]) { r(x + k, y - 12, 2, 8, STEEL[2]); px(x + k, y - 10, STEEL[3]); px(x + k, y - 6, STEEL[3]); }
  for (const [i, j] of [[10, 8], [11, 8], [12, 7], [14, 9], [22, 6], [23, 7], [3, 9]]) px(x + i, y - 14 + j, "#7a4a3a"); // óxido
  for (const k of [6, 20]) { disc(x + k, y - 2, 2, STEEL[0]); disc(x + k, y - 2, 1, STEEL[2]); px(x + k + (roll & 1), y - 2 + ((roll >> 1) & 1), STEEL[3]); }
}

export function drawDeep(ctx: Ctx, w: number, h: number, ox: number, t: number, dark: boolean) {
  use(ctx);
  ctx.clearRect(0, 0, w, h);
  ctx.drawImage(layer(`deep|${w}x${h}x${ox}${dark}`, w, h, () => gallery(w, h, ox, dark)), 0, 0);

  // el mapache empuja la vagoneta hasta la escalera y vuelve a por más
  const T = t % 15000, go = ease(T, 1200, 5600), back = ease(T, 8200, 13000);
  const moving = t > 0 && ((T > 1200 && T < 5600) || (T > 8200 && T < 13000)), u = 219 + 46 * (go - back), x = ox + u;
  const step = moving ? Math.floor(t / 170) % 2 : 0;
  raccoon(x - 16, FLOOR, step, back > 0 && back < 1, true);
  cart(x, FLOOR - 2, Math.floor(u / 2));

  // faroles: llama y luz
  for (const l of LAMPS) {
    if (l > w - ox) continue;
    const f = t ? Math.floor(t / 210 + l) % 3 : 1, lx = ox + l;
    r(lx - 2, BEAM + 10, 5, 5, P.lamp); r(lx - 1, BEAM + 11 - (f === 1 ? 1 : 0), 3, 4, P.lampLight); px(lx, BEAM + 12, "#fffdf0");
    for (const [q, a] of [[19 + (f & 1), 0.07], [11, 0.1], [6, 0.13]]) disc(lx, BEAM + 12, q, `rgba(255,190,110,${a})`);
  }
  // destellos de los cristales
  if (t) for (const [i, [su, y]] of [[172, 61], [164, 67], [170, 38], [178, 68]].entries()) {
    const k = (t / 260 + i * 5) % 23;
    if (k > 3) continue;
    px(ox + su, y, "#ffffff");
    if (k > 1 && k < 2.4) for (const [a, q] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) px(ox + su + a, y + q, "rgba(255,255,255,.6)");
  }
}

/** Baldosa de tierra: vetas, cantos y motas. Con transparencias, vale para los dos temas. */
export function soilTile(ctx: Ctx, w: number, h: number) {
  use(ctx);
  const rand = rng(77), dim = (a: number) => `rgba(20,8,16,${a})`, lit = (a: number) => `rgba(255,232,210,${a})`;
  // vetas onduladas, rotas a trozos
  for (let s = 0; s < 4; s++)
    for (let x = 0; x < w; x++) {
      const y = 16 + s * 30 + Math.round(Math.sin((x / w) * Math.PI * 2 + s * 2) * 3 + Math.sin((x / w) * Math.PI * 6 + s) * 1.2);
      if (grain(x >> 3, s, 60) > 0.35) { px(x, y, dim(0.16)); if (grain(x >> 2, s, 61) > 0.4) px(x, y + 1, dim(0.09)); if (grain(x >> 2, s, 62) > 0.6) px(x, y - 1, lit(0.06)); }
    }
  // motas
  for (let i = 0; i < 90; i++) { const x = rand() * w, y = rand() * h, n = 1 + rand() * 3; r(x, y, n, 1, rand() < 0.6 ? dim(0.16) : lit(0.07)); }
  // cantos rodados, con luz por arriba y sombra por debajo
  for (let i = 0; i < 13; i++) {
    const a = 2 + rand() * 3, b = 1.4 + rand() * 1.6, cx = 6 + rand() * (w - 12), cy = 5 + rand() * (h - 10);
    for (let y = -4; y <= 4; y++) for (let x = -6; x <= 6; x++) {
      const q = Math.hypot(x / a, y / b);
      if (q <= 1.05) px(cx + x, cy + y, lit(y < -b * 0.25 && x > -a * 0.7 ? 0.24 : y > b * 0.45 ? 0.07 : 0.14));
      else if (y > 0 && Math.hypot(x / a, (y - 1) / b) <= 1.05) px(cx + x, cy + y, dim(0.24));
    }
  }
}
