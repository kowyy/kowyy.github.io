// La casa y el castillete de la superficie. (x, g) es la esquina de abajo a la izquierda, a ras de suelo.
import { disc, line, P, px, r } from "./kit";
import { dither, grain, leaves, type Tones } from "./landscape";

const DAY = {
  wall: "#efe3c8", wallLit: "#faf3df", wallSh: "#d6c6a4", wallDeep: "#bba985",
  beam: "#8a5a3c", beamLit: "#ab7850", beamSh: "#623d2a",
  roof: ["#8f342e", "#b9483d", "#d25a4c", "#e87a62"] as Tones,
  brick: ["#6d4a42", "#8d6153", "#a87768", "#c29482"] as Tones,
  stone: ["#6f6673", "#8f8691", "#aba2aa", "#c9c1c4"] as Tones,
  glass: "#8fc3d8", glassSh: "#6da6c2", glassLit: "#d5eef4", inside: "#8fc3d8",
  door: ["#23655f", "#3a938a", "#4fb3a9", "#7dd0c6"] as Tones,
  ivy: ["#2c5e36", "#45803f", "#64a04a", "#93c462"] as Tones,
  steel: ["#443c57", "#6a6080", "#8d82a4", "#b4aac6"] as Tones,
  gold: ["#8a6a2c", "#c39238", "#e8c15a", "#f8e6a8"] as Tones,
};
const NIGHT: typeof DAY = {
  wall: "#81705f", wallLit: "#948270", wallSh: "#685a50", wallDeep: "#4f4543",
  beam: "#4d3528", beamLit: "#644636", beamSh: "#35241f",
  roof: ["#47201f", "#632a28", "#7c332f", "#9c4a40"],
  brick: ["#3a2d35", "#4e3d46", "#5e4b54", "#735f68"],
  stone: ["#38324a", "#4b4460", "#5d546c", "#776d86"],
  glass: "#ffb35c", glassSh: "#ec9748", glassLit: "#ffe0a4", inside: "#ffc67c",
  door: ["#173634", "#214a48", "#2c5a58", "#41736f"],
  ivy: ["#16291f", "#1f3a29", "#2c4e33", "#3f6741"],
  steel: ["#2f293e", "#4c4462", "#6d6484", "#8f86a8"],
  gold: ["#5f4722", "#9a742f", "#d8a94a", "#f0c869"],
};
const palette = (dark: boolean) => (dark ? NIGHT : DAY);
type Pal = typeof DAY;

/** Tejado de tejas con caída de cuento: `inset(j)` es lo que se mete cada fila por cada lado. */
function tiles(x: number, y: number, w: number, h: number, inset: (j: number) => number, T: Tones) {
  for (let j = 0; j < h; j++) {
    const a = x + inset(j), b = x + w - inset(j), row = Math.floor((h - 1 - j) / 4), k = 3 - ((h - 1 - j) % 4); // k: fila dentro de la teja
    for (let i = a; i < b; i++) {
      const q = i - x + (row % 2) * 3, col = Math.floor(q / 6), s = q % 6, g = grain(col, row, 7);
      // cada teja: canto oscuro, lomo con brillo y borde de abajo en sombra
      let tone = g > 0.9 ? 3 : g < 0.12 ? 1 : 2;
      if (k === 3) tone = s === 0 ? 0 : 1;
      else if (s === 0) tone = k === 0 ? 1 : 0;
      else if (k === 0 && s > 3) tone = 3;
      if (i < a + 4 && dither(i, y + j, 0.5)) tone = Math.max(0, tone - 1);
      px(i, y + j, T[tone]);
    }
    px(a, y + j, T[0]); px(b - 1, y + j, T[j % 4 === 3 ? 1 : 3]);
  }
}

function pane(x: number, y: number, w: number, h: number, C: Pal, cols: number, rows: number) {
  r(x - 2, y - 2, w + 4, h + 4, C.beam); r(x - 2, y - 2, w + 4, 1, C.beamLit); r(x + w + 1, y - 2, 1, h + 4, C.beamLit); r(x - 2, y - 1, 1, h + 3, C.beamSh);
  r(x, y, w, h, C.glass); r(x, y, w, 1, C.glassSh); r(x, y, 1, h, C.glassSh);
  bars(x, y, w, h, C, cols, rows);
}
function bars(x: number, y: number, w: number, h: number, C: Pal, cols: number, rows: number) {
  for (let i = 1; i < cols; i++) r(x + Math.round((w * i) / cols) - (w % 2 ? 1 : 0), y, 1, h, C.beam);
  for (let i = 1; i < rows; i++) r(x, y + Math.round((h * i) / rows) - (h % 2 ? 1 : 0), w, 1, C.beam);
}
/** Brillo en diagonal del cristal */
function shine(x: number, y: number, n: number, col: string) {
  for (let i = 0; i < n; i++) { r(x + n - i, y + i, 2, 1, col); if (i > 1) px(x + n - i + 4, y + i, col); }
}

/** Alféizar con jardinera de flores que cuelgan. */
function flowers(x: number, y: number, w: number, C: Pal, dark: boolean) {
  r(x, y, w, 4, C.beam); r(x, y, w, 1, C.beamLit); r(x, y + 3, w, 1, C.beamSh); r(x + 3, y + 4, 2, 1, C.beamSh); r(x + w - 5, y + 4, 2, 1, C.beamSh);
  const hues = dark ? ["#a5617f", "#a98a47", "#a8463f", "#b5a89a"] : [P.pink, P.yellow, P.red, "#fff6e6"];
  for (let i = 0; i < w; i++) {
    const g = grain(i, 3, 2), up = 1 + Math.floor(g * 3);
    r(x + i, y - up, 1, up, C.ivy[1 + (i % 2)]);
    if (g > 0.72) r(x + i, y, 1, 2, C.ivy[1]);
  }
  for (let i = 0, k = 0; i < w - 1; i += 3 + (k % 2), k++) {
    const y1 = y - 3 - Math.floor(grain(k, 1, 5) * 2), col = hues[k % 4];
    r(x + i, y1, 2, 2, col); px(x + i + 1, y1, "#ffffff55"); px(x + i, y1 + 2, C.ivy[0]);
  }
}

/** Todo lo que no se mueve de la casa. */
export function cottage(x: number, g: number, dark: boolean) {
  const C = palette(dark);

  // chimenea de ladrillo
  r(x + 57, g - 84, 11, 30, C.brick[1]);
  for (let j = 0; j < 30; j += 3)
    for (let i = 0; i < 11; i++) {
      const s = (i + (j % 2) * 2) % 4;
      r(x + 57 + i, g - 84 + j, 1, 2, s === 3 ? C.brick[0] : C.brick[grain((i + (j % 2) * 2) >> 2, j, 8) > 0.6 ? 3 : 2]);
      px(x + 57 + i, g - 82 + j, C.brick[0]);
    }
  for (let j = 0; j < 30; j++) if (j % 3 !== 2) { r(x + 57, g - 84 + j, 2, 1, C.brick[1]); px(x + 67, g - 84 + j, C.brick[3]); }
  r(x + 55, g - 87, 15, 3, C.stone[1]); r(x + 55, g - 87, 15, 1, C.stone[3]); r(x + 55, g - 85, 15, 1, C.stone[0]);
  r(x + 59, g - 90, 3, 3, C.brick[2]); r(x + 64, g - 89, 3, 2, C.brick[2]); r(x + 59, g - 90, 3, 1, C.brick[0]); r(x + 64, g - 89, 3, 1, C.brick[0]);

  // muro: encalado con desconchones, a la sombra bajo el alero y en la esquina izquierda
  r(x, g - 36, 82, 36, C.wall);
  for (let j = 0; j < 30; j++)
    for (let i = 0; i < 82; i++) {
      const s = j < 3 ? 1 : j < 7 ? (7 - j) * 0.2 : 0, e = i < 6 ? 0.55 : i < 10 ? 0.25 : 0;
      if (dither(x + i, j, Math.max(s, e))) px(x + i, g - 36 + j, C.wallSh);
      else if (grain((x + i) >> 1, j, 11) > 0.965) px(x + i, g - 36 + j, C.wallDeep);
      else if (grain((x + i) >> 2, j, 12) > 0.94) px(x + i, g - 36 + j, C.wallLit);
    }
  // ladrillo a la vista donde ha saltado la cal
  for (const [bx, by, bw] of [[42, 14, 5], [43, 12, 3], [41, 16, 4], [72, 25, 4], [73, 23, 5]]) { r(x + bx, g - by, bw, 2, C.brick[2]); r(x + bx, g - by + 1, bw, 1, C.brick[1]); }
  // entramado de madera
  for (const bx of [0, 37, 79]) { r(x + bx, g - 36, 3, 31, C.beam); r(x + bx + 2, g - 36, 1, 31, C.beamLit); r(x + bx, g - 36, 1, 31, C.beamSh); for (let j = 4; j < 28; j += 9) px(x + bx + 1, g - 34 + j, C.beamSh); }
  for (let i = 0; i < 6; i++) { r(x + 40 + i, g - 29 - i, 2, 1, C.beam); r(x + 35 - i, g - 29 - i, 2, 1, C.beam); r(x + 77 - i, g - 29 - i, 2, 1, C.beam); }
  // zócalo de piedra
  for (let row = 0, y = g - 6; row < 2; row++, y += 3)
    for (let i = 0, k = 0; i < 84; k++) {
      const w = Math.min(84 - i, 4 + Math.floor(grain(k, row, 13) * 5)), t = 1 + Math.floor(grain(k, row, 14) * 2);
      r(x - 1 + i, y, w, 3, C.stone[t]); r(x - 1 + i, y, w - 1, 1, C.stone[t + 1]); r(x - 1 + i, y + 2, w, 1, C.stone[0]); r(x - 1 + i, y, 1, 3, C.stone[0]);
      i += w;
    }

  // tejado
  const top = g - 70, n = 34;
  tiles(x - 7, top, 96, n, (j) => Math.round(31 * (1 - (j / (n - 1)) ** 1.35)), C.roof);
  for (let i = 0; i < 36; i += 4) { r(x + 23 + i, top - 2, 4, 3, C.roof[2]); r(x + 23 + i, top - 2, 3, 1, C.roof[3]); r(x + 23 + i, top - 1, 1, 2, C.roof[0]); }
  r(x - 8, g - 37, 98, 2, C.beam); r(x - 8, g - 37, 98, 1, C.beamLit); r(x - 7, g - 35, 96, 1, C.beamSh);
  for (let i = 0; i < 82; i += 8) r(x + i + 3, g - 35, 2, 2, C.beamSh); // canecillos
  // musgo en las tejas
  for (const [mx, my, m] of [[2, 41, 5], [10, 45, 3], [74, 42, 4], [66, 46, 3], [22, 58, 3]]) for (let i = 0; i < m; i++) { px(x + mx + i, g - my + (i % 2), C.ivy[2]); if (i % 2) px(x + mx + i, g - my + 2, C.ivy[1]); }

  // buhardilla con su tejadillo curvo
  const dx = x + 28;
  r(dx, g - 58, 22, 18, C.wall); r(dx, g - 58, 22, 3, C.wallSh); r(dx, g - 58, 2, 18, C.beam); r(dx + 20, g - 58, 2, 18, C.beam); r(dx + 21, g - 58, 1, 18, C.beamLit);
  r(dx + 22, g - 57, 2, 17, C.roof[0]); r(dx, g - 40, 22, 1, C.beamSh);
  pane(dx + 5, g - 54, 12, 11, C, 2, 2);
  if (dark) { r(dx + 5, g - 54, 2, 11, "#c2593f"); r(dx + 15, g - 54, 2, 11, "#c2593f"); r(dx + 6, g - 45, 2, 2, "#c2593f"); }
  else shine(dx + 6, g - 53, 4, C.glassLit);
  bars(dx + 5, g - 54, 12, 11, C, 2, 2);
  // sombra que echa sobre las tejas, para despegarlo del tejado grande
  for (let j = 0; j < 13; j++) { const q = Math.round(11 * (1 - (Math.min(j, 10) / 10) ** 1.5)); r(dx - 6 + q, g - 68 + j, 34 - q * 2, 1, C.roof[0]); }
  tiles(dx - 4, g - 68, 30, 11, (j) => Math.round(11 * (1 - (j / 10) ** 1.5)), C.roof);
  r(dx + 6, g - 70, 10, 1, C.roof[0]); r(dx + 7, g - 69, 8, 1, C.roof[3]); r(dx - 4, g - 57, 30, 1, C.beam); r(dx - 4, g - 56, 30, 1, C.beamSh);

  // contraventanas y ventana grande (lo de dentro lo pinta `alive`)
  for (const sx of [3, 32]) {
    r(x + sx, g - 33, 5, 23, C.door[1]); r(x + sx, g - 33, 5, 1, C.door[3]); r(x + sx, g - 33, 1, 23, C.door[0]);
    for (let j = 3; j < 21; j += 2) if (j !== 11) r(x + sx + 1, g - 33 + j, 3, 1, C.door[j % 4 === 1 ? 0 : 2]);
  }

  // puerta con arco
  const px0 = x + 49;
  for (let j = 0; j < 27; j++) { const q = [5, 3, 2, 1, 1][j] ?? 0; r(px0 + q, g - 33 + j, 20 - q * 2, 1, C.beam); px(px0 + 19 - q, g - 33 + j, C.beamLit); px(px0 + q, g - 33 + j, C.beamSh); }
  for (let j = 0; j < 25; j++) { const q = [4, 2, 1, 1][j] ?? 0; r(px0 + 2 + q, g - 31 + j, 16 - q * 2, 1, C.door[2]); }
  for (const i of [6, 10, 14]) { r(px0 + i, g - 30, 1, 24, C.door[0]); r(px0 + i + 1, g - 30, 1, 24, C.door[3]); }
  r(px0 + 2, g - 27, 1, 21, C.door[0]); r(px0 + 3, g - 11, 14, 1, C.door[0]); r(px0 + 3, g - 10, 14, 1, C.door[3]);
  for (const y of [13, 24]) { r(px0 + 2, g - y, 7, 1, P.ink2); px(px0 + 9, g - y - 1, P.ink2); } // herrajes
  disc(px0 + 10, g - 22, 4, C.beam); disc(px0 + 10, g - 22, 3, C.glass); r(px0 + 10, g - 25, 1, 7, C.beam); r(px0 + 7, g - 22, 7, 1, C.beam); px(px0 + 12, g - 24, C.glassLit);
  r(px0 + 15, g - 16, 2, 2, C.gold[2]); px(px0 + 16, g - 16, C.gold[3]);
  // escalones y felpudo
  r(px0 - 2, g - 6, 24, 3, C.stone[2]); r(px0 - 2, g - 6, 24, 1, C.stone[3]); r(px0 - 2, g - 4, 24, 1, C.stone[0]);
  r(px0 - 5, g - 3, 30, 3, C.stone[1]); r(px0 - 5, g - 3, 30, 1, C.stone[3]); r(px0 - 5, g - 1, 30, 1, C.stone[0]);
  r(px0 + 4, g - 7, 12, 1, C.brick[1]);
  // farol
  r(x + 71, g - 30, 5, 1, P.ink); r(x + 73, g - 29, 1, 2, P.ink); r(x + 71, g - 27, 5, 1, P.ink); r(x + 72, g - 26, 3, 4, dark ? P.lampLight : "#fff6cf"); r(x + 71, g - 26, 1, 4, P.ink); r(x + 75, g - 26, 1, 4, P.ink); r(x + 72, g - 22, 3, 1, P.ink);

  // hiedra: sube por la esquina derecha y se mete en el tejado
  for (const [ix, iy, s] of [[82, 3, 3], [80, 7, 3], [83, 11, 2], [81, 15, 3], [82, 20, 2], [80, 24, 2], [82, 28, 3], [80, 33, 2], [84, 35, 3], [80, 38, 2], [76, 40, 2]]) leaves(x + ix, g - iy, s, C.ivy, ix + iy);
  if (dark) for (let j = -9; j <= 9; j++) for (let i = -9; i <= 9; i++) if (Math.hypot(i, j) < 9.4) px(x + 73 + i, g - 24 + j, `rgba(255,196,110,${Math.hypot(i, j) < 5.4 ? 0.26 : 0.12})`);
}

const SMOKE: [number, number][] = [[0, 1], [1, 2], [-1, 2], [2, 3]];
/** La ventana grande y el humo, que es lo que se mueve. */
export function alive(x: number, g: number, t: number, dark: boolean) {
  const C = palette(dark), wx = x + 10, wy = g - 31, w = 20, h = 20;
  pane(wx, wy, w, h, C, 1, 1);
  // cuarto y cortinas
  r(wx, wy, w, h, C.inside);
  if (dark) for (let j = 0; j < h; j++) for (let i = 0; i < w; i++) if (dither(i, j, 0.75 - Math.hypot(i - 10, j) / 14)) px(wx + i, wy + j, "#ffd99a");
  const cloth = dark ? ["#8c3a34", "#b04c40"] : ["#d8d0c0", "#fbf6ea"];
  for (let j = 0; j < h; j++) { const a = j < 9 ? 3 - (j >> 2) : 1; r(wx, wy + j, a, 1, cloth[1]); px(wx + a - 1, wy + j, cloth[0]); r(wx + w - a, wy + j, a, 1, cloth[1]); px(wx + w - a, wy + j, cloth[0]); }
  r(wx, wy, w, 2, cloth[1]); for (let i = 1; i < w; i += 3) px(wx + i, wy + 1, cloth[0]);
  if (!dark) { shine(wx + 3, wy + 4, 4, C.glassLit); shine(wx + 11, wy + 12, 3, C.glassLit); }
  bars(wx, wy, w, h, C, 2, 2);
  flowers(x + 7, g - 11, 26, C, dark);

  for (let i = 0; i < 7; i++) {
    const k = t ? (t / 170 + i * 6) % 42 : i * 6, s = 1 + Math.floor(k / 11);
    const sx = x + 61 + Math.round(Math.sin(t / 1100 + i) * 1.4 + k * 0.28), sy = Math.round(g - 92 - k), a = 0.9 - k / 46;
    const [ax, ay] = SMOKE[i % 4];
    disc(sx, sy, s, dark ? `rgba(128,122,172,${a * 0.55})` : `rgba(255,255,255,${a * 0.75})`);
    if (s > 1) disc(sx + ax, sy + ay, s - 1, dark ? `rgba(96,90,140,${a * 0.5})` : `rgba(214,226,238,${a * 0.7})`);
  }
}

/** Castillete de mina: celosía de acero y tejadillo. `wheel` es la altura del eje sobre el suelo. */
export function tower(x: number, g: number, wheel: number, dark: boolean) {
  const C = palette(dark), [d, s, m, l] = C.steel, top = g - wheel;
  // tornapuntas con celosía
  for (const [side, x0, x1] of [[-1, x + 1, x - 9], [1, x + 30, x + 40]] as const) {
    const at = (y: number) => x0 + ((x1 - x0) * (y - top - 12)) / (wheel - 14);
    for (let y = top + 24, k = 0; y < g - 4; y += 10, k++) {
      line(x0, y, at(y), y, d);
      line(x0, y + 9, at(y), y, d);
    }
    line(x0, top + 12, x1, g - 3, d, 3); line(x0 + (side < 0 ? 1 : 1), top + 12, x1 + 1, g - 3, s, 1);
    r(x1 - 2, g - 4, 7, 4, C.stone[1]); r(x1 - 2, g - 4, 7, 1, C.stone[3]); r(x1 - 2, g - 1, 7, 1, C.stone[0]);
  }
  // pilares con roblones
  for (const k of [0, 30]) { r(x + k, top + 10, 2, wheel - 10, s); r(x + k + 1, top + 10, 1, wheel - 10, l); for (let y = top + 14; y < g; y += 6) px(x + k, y, d); }
  // plataforma, barandilla y rodetes
  r(x - 4, top + 8, 40, 4, s); r(x - 4, top + 8, 40, 1, l); r(x - 4, top + 11, 40, 1, d); for (let i = 0; i < 38; i += 5) px(x - 2 + i, top + 10, l);
  for (const k of [-4, 1, 30, 35]) r(x + k, top + 1, 1, 7, m);
  r(x - 4, top + 1, 6, 1, l); r(x + 30, top + 1, 6, 1, l); r(x - 4, top + 4, 6, 1, s); r(x + 30, top + 4, 6, 1, s);
  // postes, tirantes y tejadillo
  for (const k of [4, 26]) { r(x + k, top - 13, 2, 21, C.beam); r(x + k + 1, top - 13, 1, 21, C.beamLit); }
  for (let i = 0; i < 4; i++) { px(x + 6 + i, top - 8 - i, C.beam); px(x + 25 - i, top - 8 - i, C.beam); }
  tiles(x - 3, top - 23, 38, 11, (j) => Math.round(15 * (1 - (j / 10) ** 1.4)), C.roof);
  r(x + 11, top - 24, 10, 1, C.roof[3]); r(x - 4, top - 12, 40, 1, C.beamSh);
  // veleta
  r(x + 16, top - 32, 1, 8, d); r(x + 12, top - 30, 8, 1, d); px(x + 20, top - 31, d); px(x + 20, top - 29, d); px(x + 11, top - 30, C.gold[2]); disc(x + 16, top - 33, 1, C.gold[2]); px(x + 17, top - 34, C.gold[3]);
  // farolillo colgado
  r(x + 34, top + 12, 1, 3, d); r(x + 33, top + 15, 3, 4, dark ? P.lampLight : C.gold[2]); r(x + 33, top + 15, 3, 1, d); r(x + 33, top + 19, 3, 1, d);
}

/** La polea, que gira con el ascensor. */
export function wheel(x: number, y: number, turn: number, dark: boolean) {
  const C = palette(dark), [d, s, , l] = C.steel, [gd, g1, g2, g3] = C.gold;
  // llanta hueca: por dentro se ve el paisaje
  for (let j = -9; j <= 9; j++)
    for (let i = -9; i <= 9; i++) {
      const q = Math.hypot(i, j), v = i * 0.5 - j;
      if (q < 5.4 || q > 9.4) continue;
      px(x + i, y + j, q > 8.4 ? d : q < 6.4 ? gd : v > 4 ? g3 : v > -3 ? g2 : g1);
    }
  for (let i = 0; i < 6; i++) { const a = turn + (i * Math.PI) / 3; line(x, y, x + Math.cos(a) * 6, y + Math.sin(a) * 6, i % 3 ? g2 : g3); }
  disc(x, y, 2, d); r(x - 1, y - 1, 3, 3, s); px(x + 1, y - 1, l);
}
