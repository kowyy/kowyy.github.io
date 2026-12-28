// Útiles de dibujo de la casa en sección: rectángulos, discos, letras de 3 × 5 y personajes.
// Comparte paleta y gatos con la habitación (src/room/render.ts).
import { BALL, HEAD_ZZZ, LOAF, P, type Fur } from "../room/render";
import { FLOOR } from "./plan";
export { P };

export type Ctx = CanvasRenderingContext2D;
let c: Ctx;
export const use = (ctx: Ctx) => { c = ctx; };
/** Dibuja una vez en un lienzo aparte y lo guarda hasta que cambie la clave */
export function layer(key: string, w: number, h: number, paint: () => void) {
  const old = layers.get(key.split("|")[0]);
  if (old?.key === key) return old.cv;
  const cv = document.createElement("canvas"), back = c;
  cv.width = Math.max(1, w); cv.height = Math.max(1, h);
  use(cv.getContext("2d")!);
  paint();
  use(back);
  layers.set(key.split("|")[0], { key, cv });
  return cv;
}
const layers = new Map<string, { key: string; cv: HTMLCanvasElement }>();

export const r = (x: number, y: number, w: number, h: number, col: string) => {
  c.fillStyle = col;
  c.fillRect(Math.round(x), Math.round(y), Math.round(w), Math.round(h));
};
export const px = (x: number, y: number, col: string) => r(x, y, 1, 1, col);
export function disc(cx: number, cy: number, rad: number, col: string) {
  for (let j = -rad; j <= rad; j++) {
    const w = Math.round(Math.sqrt((rad + 0.35) ** 2 - j * j));
    r(cx - w, cy + j, 2 * w + 1, 1, col);
  }
}
export function line(x0: number, y0: number, x1: number, y1: number, col: string, w = 1) {
  const n = Math.max(1, Math.round(Math.max(Math.abs(x1 - x0), Math.abs(y1 - y0))));
  for (let i = 0; i <= n; i++) r(x0 + ((x1 - x0) * i) / n, y0 + ((y1 - y0) * i) / n, w, w, col);
}
export function map(x: number, y: number, rows: string[], pal: Record<string, string>, flip = false) {
  rows.forEach((row, j) => {
    for (let i = 0; i < row.length; i++) {
      const col = pal[row[flip ? row.length - 1 - i : i]];
      if (col) px(x + i, y + j, col);
    }
  });
}
/** Generador de números con semilla: la misma habitación sale siempre igual */
export function rng(seed: number) {
  return () => (seed = (seed * 1664525 + 1013904223) >>> 0) / 2 ** 32;
}
export const clamp01 = (v: number) => Math.min(1, Math.max(0, v));
/** 0 → 1 entre a y b, con arranque y frenada suaves */
export const ease = (v: number, a: number, b: number) => {
  const k = clamp01((v - a) / (b - a));
  return k * k * (3 - 2 * k);
};

// Letras de 3 × 5: cada cifra octal es una fila
const FONT: Record<string, string> = {
  A: "25755", B: "65656", C: "34443", D: "65556", E: "74647", F: "74644", G: "34553", H: "55755", I: "72227",
  J: "11152", K: "55655", L: "44447", M: "57755", N: "65555", O: "25552", P: "65644", Q: "25563", R: "65655",
  S: "34216", T: "72222", U: "55557", V: "55552", W: "55775", X: "55255", Y: "55222", Z: "71247",
  0: "75557", 1: "26227", 2: "61247", 3: "61216", 4: "55711", 5: "74616", 6: "34757", 7: "71122", 8: "75757", 9: "75716",
  "-": "00700", ",": "00024", "=": "07070", "{": "32623", "}": "62326", "(": "24442", ")": "21112",
  "+": "02720", "#": "57575", ".": "00002", "/": "11244", "&": "25253", "?": "61202",
};
export const textW = (s: string, k = 1) => (s.length * 4 - 1) * k;
export function text(x: number, y: number, s: string, col: string, k = 1) {
  [...s].forEach((ch, i) =>
    [...(FONT[ch] ?? "00000")].forEach((d, j) => {
      for (let b = 0; b < 3; b++) if (Number(d) & (4 >> b)) r(x + (i * 4 + b) * k, y + j * k, k, k, col);
    }),
  );
}

export const table = (x: number, w: number, y: number) => {
  r(x, y, w, 3, P.wood); r(x, y, w, 1, P.woodLight); r(x, y + 3, w, 1, "#8a6a42");
  for (const lx of [x + 3, x + w - 6]) { r(lx, y + 4, 3, FLOOR - y - 4, P.woodDark); r(lx + 2, y + 4, 1, FLOOR - y - 4, "#8a6a42"); }
};
export const shadow = (x: number, w: number) => r(x, FLOOR + 1, w, 2, "rgba(40,20,30,0.35)");

/** Lámpara de techo con pantalla y su cono de luz (la luz se pinta al final, con `glow`). */
export function lamp(x: number, len: number, on: boolean) {
  r(x, 0, 1, len, P.ink);
  r(x - 2, len, 5, 2, P.greyDark);
  r(x - 5, len + 2, 11, 2, P.redDark);
  r(x - 7, len + 4, 15, 3, P.red);
  r(x - 7, len + 4, 4, 1, "#f18b60");
  r(x - 3, len + 7, 7, 2, on ? P.lampLight : P.greyDark);
}
export function glow(x: number, y: number, h: number, spread: number, a = 0.05) {
  c.save();
  c.globalCompositeOperation = "screen";
  for (const [k, al] of [[1, a], [0.72, a], [0.44, a * 1.2]])
    for (let j = 0; j < h; j++) {
      const w = Math.round((7 + (j / h) * spread) * k / 2) * 2;
      r(x - w, y + j, w * 2 + 1, 1, `rgba(255,190,110,${al})`);
    }
  c.restore();
}

// ---------- personajes ----------
const ADAM = [
  "....kkkkkkk....",
  "...kyyllyyyk...",
  "..kyyllyyyyyk..",
  "..yyllyyyyyyy..",
  "..yylyyyyyyyy..",
  "..yyyyyysyyyy..",
  "..ysysssssysy..",
  ".kksssssssssKk.",
  ".kkseessseeskk.",
  ".kKseissseisKk.",
  ".kksssssssssKk.",
  "...sssmmsssd...",
  "....sssssss....",
  "......ddd......",
  "....hfffffh....",
  "...hffffffff...",
  "..hffffffffff..",
  "..hfofffffoff..",
  "..hfofffffoff..",
  "..hfofffffoff..",
  "..hfofffffoff..",
  "..hfofffffoff..",
  "..ffofffffoff..",
  "..ffofffffoff..",
  "..ssooooooosd..",
  "..ssjjjjjjjsd..",
  "....ljjjjjj....",
  "....ljjJjjj....",
  "....ljjJjjJ....",
  "....ljjJjjJ....",
  "....ljjJjjJ....",
  "....ljjJjjJ....",
  "....ljjJjjJ....",
  "....ljjJjjJ....",
  "....bbB.bbB....",
  "...bbbB.bbbB...",
  "...BBBB.BBBB...",
];
export function adam(x: number, y: number, blink = false) {
  const pal = {
    k: P.ink2, K: P.sweaterLight, y: P.hair, l: P.hairLight, s: P.skin, d: P.skinDark, m: P.mouth,
    e: blink ? P.skin : P.eye, i: blink ? P.skinDark : P.ink, h: "#af7955", f: "#855337", o: "#623924",
    j: P.jeans, J: P.jeansDark, b: "#874b31", B: "#603323",
  };
  map(x, y, ADAM, pal);
}

const PENGUIN = [
  "....kkkkk.....",
  "...kkkkkkk....",
  "..kkwwkwwkk...",
  "..kwwwwwwwk...",
  "..kwiwwwiwk...",
  "..kwwwoowwk...",
  "..kkwwoowkk...",
  "..kkwwwwwkk...",
  ".kkwwwwwwwkk..",
  ".kkwwwwwwwkk..",
  "kkwwwwwwwwwkk.",
  "kkwwwwwwwwwkk.",
  "kkwwwwwwwwwkk.",
  "k.wwwwwwwwwkk.",
  "..kwwwwwwwk...",
  "..kkwwwwwkk...",
];
/** El pingüino del icono de Journey, con o sin archivo. */
export function penguin(x: number, y: number, step: number, file: string | null, left: boolean) {
  const pal = { k: "#121018", w: "#f7f3ea", i: "#121018", o: P.lamp };
  map(x, y - (step ? 1 : 0), PENGUIN, pal, left);
  r(x + 2 + (step ? 1 : 0), y + 16, 4, 2, P.lamp);
  r(x + 8 - (step ? 1 : 0), y + 16, 4, 2, P.lamp);
  if (file) {
    const fx = left ? x - 5 : x + 8, fy = y + 5 - (step ? 1 : 0);
    r(fx, fy, 11, 10, P.paper);
    r(fx + 8, fy, 3, 3, P.woodDark);
    r(fx, fy + 9, 11, 1, "#d8ccb0");
    text(fx + 2, fy + 3, "{}", file);
  }
}

/** Robot de taller: el que carga cajas y cacharrea en las habitaciones generadas. */
export function robot(x: number, y: number, col: string, step: number) {
  r(x + 5, y - 3, 1, 3, P.greyDark); px(x + 5, y - 4, P.red);
  r(x, y, 11, 10, P.ink); r(x + 1, y + 1, 9, 8, col); r(x + 1, y + 1, 9, 1, P.paper);
  r(x + 2, y + 3, 7, 3, P.ink); px(x + 3, y + 4, P.lampLight); px(x + 7, y + 4, P.lampLight);
  r(x + 2 + step, y + 10, 3, 3, P.greyDark); r(x + 7 - step, y + 10, 3, 3, P.greyDark);
}

// Contorno, antifaz con cejas claras y morro blanco (17 × 20). Las patas van aparte, para andar.
const RACCOON = [
  "..kk.........kk..",
  ".kgpk.......kpgk.",
  ".kgpgkkkkkkkgpgk.",
  ".kgggggglggggggk.",
  "kggglllgdglllgggk",
  "kglllmmldlmmlllgk",
  "kglmmemmdmmemmlgk",
  "kwmmmimmwmmimmmwk",
  "kwwmmmmwwwmmmmwwk",
  ".kwwmmwwnwwmmwwk.",
  "..kkwwwwnwwwwkk..",
  "....kkwwwwwkk....",
  "...kggkkkkkggk...",
  "..kgggwwwwwgggk..",
  "..kggwwwwwwwggk..",
  ".kmggwwwwwwwggmk.",
  ".kmmgwwwwwwwgmmk.",
  "..kkgglwwwlggkk..",
];
const TAIL = [
  "..kkk..",
  ".kmmmk.",
  "kmmmmmk",
  "kggggdk",
  "kmmmmdk",
  "kggggdk",
  ".kmmmmk",
  ".kggggd",
  "..kmmmm",
  "...kggg",
];
/** El mapache, de pie sobre `ground`. Mide 17 × 20 y la cola asoma por detrás. */
export function raccoon(x: number, ground: number, step: number, left = false, helmet = false) {
  const pal = { k: "#2a2430", g: "#9a90a0", d: "#6d6377", l: "#c3bac6", w: "#f3ecdf", m: "#453c4e", p: "#d99aa6", e: "#fffdf0", i: "#15111b", n: "#15111b" };
  const y = ground - 20;
  map(left ? x + 13 : x - 3, y + 8 + step, TAIL, pal, left);
  for (const [fx, up] of [[4, step], [10, 0]]) { r(x + fx - 1, y + 18 - up, 5, 2, pal.k); r(x + fx, y + 18 - up, 3, 1, pal.m); }
  map(x, y - step, RACCOON, pal, left);
  if (helmet) {
    // casco de minero, con su frontal
    r(x + 6, y - 3 - step, 5, 1, "#a8641f"); r(x + 5, y - 2 - step, 7, 4, P.lamp); r(x + 5, y - 2 - step, 3, 1, P.lampLight); r(x + 11, y - 1 - step, 1, 3, "#d9843a"); r(x + 4, y + 2 - step, 9, 1, "#a8641f");
    r(x + 7, y - 1 - step, 3, 3, "#6d6377"); r(x + 7, y - step, 3, 1, "#fffdf0"); r(x + 8, y - 1 - step, 1, 3, "#fffdf0");
  }
}

/** El búho de la estantería, ahora de ventanilla. */
export function owl(x: number, y: number, blink: boolean) {
  const tan = "#e5c49e", sh = "#c59b75", white = "#faf7f1";
  r(x + 5, y, 9, 1, tan);
  r(x + 3, y + 1, 13, 1, tan);
  r(x + 2, y + 2, 15, 18, tan);
  r(x + 1, y + 5, 17, 13, tan);
  r(x + 16, y + 6, 2, 12, sh);
  r(x + 5, y + 12, 9, 8, white);
  for (const k of [0, 1]) {
    r(x + 3 + k * 7, y + 3, 6, 7, white);
    if (blink) r(x + 4 + k * 7, y + 6, 4, 1, P.ink2);
    else { r(x + 4 + k * 7, y + 5, 3, 3, P.ink); px(x + 4 + k * 7, y + 5, white); }
  }
  r(x + 8, y + 7, 3, 2, "#eb874e");
  px(x + 9, y + 9, "#cf6841");
  // visera de contable
  r(x + 2, y, 15, 2, P.tealDark);
  r(x - 1, y + 2, 14, 2, P.teal);
  // pajarita de hojas
  r(x + 6, y + 11, 3, 2, P.teal); r(x + 10, y + 11, 3, 2, P.teal); px(x + 9, y + 12, P.tealDark);
}

export function cat(x: number, y: number, f: Fur, t: number, ball: boolean) {
  const pal = { o: f.d, b: f.b, d: f.d, l: f.l, s: f.s, w: f.w, p: P.pink, n: P.pink, k: f.o };
  const body = ball ? BALL : LOAF, br = Math.floor(t / 1100) % 2;
  if (br) map(x, y + 4, [body[4]], pal);
  map(x, y - br, body.slice(0, 5), pal);
  map(x, y + 5, body.slice(5), pal);
  map(x, y + (ball ? 2 : 0), HEAD_ZZZ, pal);
}
