// La superficie: el paisaje que se ve desde la ventana de la habitación, la casa y el castillete
// del ascensor. El lienzo ocupa todo el ancho; `ox` es la x en la que empieza la casa de 320.
// Lo quieto se dibuja una vez en capas (`layer`); en cada fotograma solo se pinta lo que se mueve.
import { alive, cottage, tower, wheel } from "./cottage";
import { adam, disc, layer, P, px, r, rng, use, type Ctx } from "./kit";
import { bush, cloud, CLOUD_H, CLOUD_W, dither, fir, grain, hill, mountain, oak, skyBands, type Rock, type Tones } from "./landscape";
import { CAR_H, SHAFT } from "./plan";

export const GROUND = 16; // filas de tierra al pie del lienzo
/** altura del eje de la polea sobre el suelo */
export const WHEEL = 74;
const HOUSE = 176; // x de la casa

const DAY = {
  sky: ["#9fd2ec", "#aedaee", "#bfe3f0", "#d0ebf1", "#e2f1ec", "#f3f1de"],
  cloud: ["#b9d3e6", "#d6e6f1", "#f1f7fb", "#ffffff"] as Tones,
  back: { lit: "#c3d3ea", mid: "#b9cae4", shade: "#aec1de", deep: "#a7bbda", snow: "#eef4fb", snowMid: "#e0eaf6", snowShade: "#d2dff0" } as Rock,
  rock: { lit: "#a7b7dc", mid: "#8fa3cf", shade: "#7a90c0", deep: "#667cae", snow: "#ffffff", snowMid: "#dfe8f6", snowShade: "#bccbe6" } as Rock,
  haze: "#dcebe6",
  far: ["#76a88c", "#86b592", "#97c29a", "#b4d3a4"] as Tones, near: ["#4d8562", "#5d9569", "#70a56f", "#93bf7c"] as Tones,
  farWood: ["#5f9680", "#6a9f85", "#7fb092", "#98c3a0"] as Tones, nearWood: ["#386b51", "#437b58", "#5a9163", "#7cad70"] as Tones,
  fir: ["#1f4f40", "#2c664a", "#3f8058", "#66a268"] as Tones,
  oak: ["#2f6840", "#46884a", "#68a552", "#9dc764"] as Tones, gold: ["#8f6a2c", "#c08d3a", "#dfb152", "#f2d47f"] as Tones,
  bark: ["#4a3026", "#6b4634", "#8d6347", "#ab7e5c"] as Tones,
  grass: ["#3f7a3c", "#549445", "#74b053", "#a5d06c"] as Tones,
  fence: ["#a99a90", "#e4dac6", "#fffaf0"], stone: ["#7d7076", "#a3979b", "#c9bfbe"],
  soil: "#6b4636", soilDark: "#593a2f", soilTop: "#4d3228",
};
const NIGHT: typeof DAY = {
  sky: ["#0f0c1c", "#13102a", "#191538", "#221c48", "#2d2558", "#3b2f66"],
  cloud: ["#1d1940", "#27224f", "#332c62", "#453c7c"],
  back: { lit: "#38306a", mid: "#342c64", shade: "#30295e", deep: "#2d2658", snow: "#565192", snowMid: "#4b4684", snowShade: "#423c78" },
  rock: { lit: "#35306a", mid: "#2d285c", shade: "#262150", deep: "#1f1b43", snow: "#8083c0", snowMid: "#5f609c", snowShade: "#484882" },
  haze: "#3b2f66",
  far: ["#1c183c", "#211c45", "#262150", "#352e66"], near: ["#141130", "#18153a", "#1e1a45", "#2c2759"],
  farWood: ["#18143a", "#1c1840", "#231e4b", "#2f2960"], nearWood: ["#100d28", "#14112f", "#1b173b", "#28234f"],
  fir: ["#0d0b1e", "#121027", "#1b1a38", "#2c2c52"],
  oak: ["#0f1023", "#15182f", "#1e233d", "#313a58"], gold: ["#1b1428", "#251b35", "#342641", "#4c3a55"],
  bark: ["#100c18", "#1a1424", "#271e33", "#352a42"],
  grass: ["#1f3f31", "#2a553a", "#376846", "#528559"],
  fence: ["#3a3350", "#5a5270", "#776e8d"], stone: ["#342d47", "#4a4260", "#655c7c"],
  soil: "#2b2136", soilDark: "#221a2d", soilTop: "#1c1526",
};
export const soilOf = (dark: boolean) => (dark ? NIGHT : DAY);

/** Montañas, colinas, bosque, suelo y casa: todo lo que tapa el cielo y no se mueve. */
function scenery(w: number, h: number, ox: number, dark: boolean) {
  const C = soilOf(dark), g = h - GROUND, at = ox + 320; // el paisaje se compone desde el borde derecho de la casa
  const from = Math.ceil(ox / 58) + 1;

  // cordillera del fondo, comida por la bruma, y la de delante: más baja a la izquierda, para dejar sitio al texto
  const pr = rng(41);
  for (let i = -from; i < (w - ox) / 58 + 1; i++) {
    const x = ox + i * 58 + 34 + pr() * 14, tall = x > ox + 150;
    mountain(x, g - (tall ? 66 : 42) - pr() * 12, g - 14, C.back, 900 + i * 13, tall ? 10 : 6);
  }
  const peaks: { x: number; top: number; s: number }[] = [];
  for (let i = -from; i < (w - ox) / 64 + 1; i++) {
    const x = Math.round(ox + i * 64 + 6 + pr() * 22), tall = x > ox + 165;
    peaks.push({ x, top: Math.round(g - (tall ? 66 : 38) - pr() * (tall ? 30 : 12)), s: 100 + i * 31 });
  }
  for (const p of peaks.sort((a, b) => a.top - b.top)) mountain(p.x, p.top, g - 14, C.rock, p.s, g - p.top > 56 ? 9 + (g - p.top) * 0.13 : 7);
  // bruma al pie
  for (let y = g - 46; y < g - 10; y++) {
    const v = (y - g + 46) / 9, n = Math.floor(v);
    r(0, y, w, 1, `${C.haze}${["00", "22", "44", "66", "77"][n]}`);
    if (v - n > 0.66) for (let x = y & 1; x < w; x += 2) px(x, y, `${C.haze}22`);
  }

  const u = (x: number) => x - ox;
  hill(w, g, (x) => Math.round(g - 27 + Math.sin(u(x) * 0.03 + 0.5) * 6 + Math.sin(u(x) * 0.083 + 1) * 3), C.far, C.farWood, ox, 2, 0.1);
  hill(w, g, (x) => Math.round(g - 17 + Math.sin(u(x) * 0.041 + 2.2) * 5 + Math.sin(u(x) * 0.11) * 2), C.near, C.nearWood, ox, 5, -0.35);

  // arboleda: se abre delante del texto y alrededor de la casa
  const span = Math.ceil(ox / 11) + 2;
  for (let i = -span; i < (w - ox) / 11 + 2; i++) {
    const q = (k: number) => grain(i, k, 23), x = i * 11 + q(1) * 7, X = Math.round(ox + x);
    const side = x < -6 || x > 336, home = x > 150 && x <= 336;
    if (home || q(2) < (side ? 0.08 : 0.3)) continue;
    const hgt = Math.round((side ? 20 : 11) + q(3) * (side ? 18 : 10));
    if (q(4) > 0.46) fir(X, g, hgt + 3, C.fir, C.bark[0], i + 500);
    else oak(X, g, hgt, q(5) > 0.8 ? C.gold : C.oak, C.bark, i + 700);
  }
  // los que arropan la casa
  oak(ox + HOUSE - 17, g, 34, C.oak, C.bark, 21); fir(ox + HOUSE - 31, g, 26, C.fir, C.bark[0], 8);
  fir(ox + HOUSE + 93, g, 38, C.fir, C.bark[0], 3); oak(ox + 328, g, 22, C.gold, C.bark, 12);

  // suelo: hierba con mechones, raicillas, capa oscura y piedras
  r(0, g, w, GROUND, C.soil);
  for (let x = 0; x < w; x++) {
    const q = grain(x - ox, 1, 5), d = 2 + Math.floor(q * 3);
    r(x, g + d, 1, 2, C.soilTop); if (q > 0.55) px(x, g + d + 2, C.soilTop);
    r(x, g, 1, d, C.grass[1]); px(x, g, C.grass[2]); px(x, g + d - 1, C.grass[0]);
    if (q > 0.93) for (let k = 0; k < 4; k++) px(x + (k >> 1), g + d + 2 + k, C.bark[2]);
  }
  for (let x = 0; x < w; x += 2) {
    const q = grain(x - ox, 2, 5);
    if (q > 0.45) r(x, g - 1 - Math.floor((q - 0.45) * 5), 1, 1 + Math.floor((q - 0.45) * 5), C.grass[q > 0.75 ? 3 : 2]);
    if (q > 0.6 && q < 0.7) px(x + 1, g - 2, C.grass[1]);
  }
  for (let i = -Math.ceil(ox / 13); i < (w - ox) / 13; i++) {
    const x = ox + i * 13 + Math.floor(grain(i, 5, 6) * 9), y = g + 8 + Math.floor(grain(i, 6, 6) * 6);
    r(x, y, 2 + grain(i, 7, 6) * 4, 1, C.soilDark);
    if (grain(i, 8, 6) > 0.6) { r(x + 5, y - 1, 4, 3, C.stone[0]); r(x + 6, y - 1, 3, 1, C.stone[1]); px(x + 5, y - 1, C.soil); px(x + 5, y + 1, C.soilDark); }
  }

  // jardín
  const H = ox + HOUSE, fence = (a: number, b: number) => {
    r(a, g - 8, b - a, 1, C.fence[1]); r(a, g - 4, b - a, 1, C.fence[1]); r(a, g - 7, b - a, 1, C.fence[0]); r(a, g - 3, b - a, 1, C.fence[0]);
    for (let x = a; x < b; x += 5) { r(x, g - 10, 3, 10, C.fence[1]); r(x + 2, g - 10, 1, 10, C.fence[2]); r(x, g - 9, 1, 9, C.fence[0]); px(x, g - 10, C.fence[0]); px(x + 1, g - 11, C.fence[2]); }
  };
  fence(H - 46, H - 18);
  tower(ox + SHAFT, g, WHEEL, dark);
  cottage(H, g, dark);
  const petal = dark ? ["#8d5670", "#96803f", "#8f8a9c"] : [P.pink, P.yellow, "#fff6e6"];
  bush(H - 3, g, 4, C.oak, 31, petal[0]); bush(H + 42, g, 3, C.oak, 36, petal[1]); bush(H + 86, g, 4, C.oak, 34, petal[2]);
  // buzón
  r(H - 13, g - 11, 2, 11, C.bark[1]); r(H - 12, g - 11, 1, 11, C.bark[2]);
  const mail = dark ? ["#4f2323", "#7c332f", "#9c4a40"] : ["#8f342e", P.red, "#ee8b74"];
  r(H - 17, g - 17, 11, 6, mail[1]); r(H - 16, g - 18, 9, 1, mail[2]); r(H - 17, g - 12, 11, 1, mail[0]); r(H - 17, g - 17, 1, 6, mail[0]); r(H - 15, g - 15, 5, 1, mail[0]); r(H - 7, g - 21, 1, 5, C.bark[2]); r(H - 7, g - 21, 3, 2, P.yellow);
  // camino de losas hasta el ascensor
  for (let i = 0; i < 5; i++) { const x = H + 76 + i * 5, k = grain(i, 1, 9) > 0.5 ? 1 : 0; if (x < ox + SHAFT - 6) { r(x, g - 1, 4, 2, C.stone[1]); r(x, g - 1, 4 - k, 1, C.stone[2]); r(x, g + 1, 4, 1, C.stone[0]); } }
  // boca del pozo
  const S = ox + SHAFT;
  r(S, g, 32, GROUND, "#0f0d17");
  for (const k of [1, 29]) { r(S + k, g, 2, GROUND, "#3a3449"); r(S + k, g, 1, GROUND, "#575069"); }
  for (const [x, n] of [[S - 5, 5], [S + 32, 6]]) { r(x, g - 1, n, GROUND + 1, "#4b4358"); r(x, g - 1, n, 1, "#8f86a8"); for (let y = g + 4; y < h; y += 5) r(x, y, n, 1, "#3d3649"); }
  // flores sueltas
  for (let i = -Math.ceil(ox / 9); i < (w - ox) / 9; i++) {
    const q = grain(i, 9, 7), x = ox + i * 9 + Math.floor(q * 40) % 9;
    if (q < 0.55 || (x > H - 4 && x < S + 40)) continue;
    r(x, g - 3, 1, 3, C.grass[1]); r(x - 1, g - 4, 3, 1, petal[i & 1 ? 0 : 2]); px(x, g - 5, petal[i & 1 ? 0 : 2]); px(x, g - 4, petal[1]);
  }
}

export function drawSky(ctx: Ctx, w: number, h: number, ox: number, t: number, dark: boolean, turn: number) {
  use(ctx);
  const C = soilOf(dark), g = h - GROUND, at = ox + 320, id = `${w}x${h}x${ox}${dark}`;
  // detrás del texto, cielo despejado
  const calm = (x: number, y: number) => y > 34 && x > ox + 8 && x < ox + (w < 200 ? 320 : 172);
  // en el móvil el titular ocupa todo el ancho: el sol baja junto a la casa
  const small = w < 200, mx = small ? ox + 148 : at - 62, my = small ? g - 84 : Math.max(26, Math.round(g * 0.2));

  ctx.drawImage(layer(`sky|${id}`, w, g, () => {
    skyBands(w, g, C.sky);
    // resplandor tramado alrededor del astro
    const halo = dark ? "#2b2552" : "#cbe7ea", R = dark ? 24 : 28;
    for (let y = -R; y <= R; y++) for (let x = -R; x <= R; x++) { const q = Math.hypot(x, y); if (q < R && dither(mx + x, my + y, Math.ceil((1 - q / R) * 4) / 4)) px(mx + x, my + y, halo); }
    if (dark) {
      disc(mx, my, 11, "#f4f1d8");
      for (let y = -11; y <= 11; y++) for (let x = -11; x <= 11; x++) if (Math.hypot(x, y) <= 11.35) { const v = Math.hypot(x - 4, y + 4) / 15; if (v > 0.62 && (v > 0.86 || dither(x, y, (v - 0.62) * 4))) px(mx + x, my + y, "#d9d4b6"); else if (v < 0.4) px(mx + x, my + y, "#fdfbea"); }
      for (const [x, y, q] of [[4, -4, 2], [-4, 3, 2], [3, 5, 1], [-3, -5, 1], [-7, -2, 1]]) { disc(mx + x, my + y, q, "#cfc9a8"); disc(mx + x + 1, my + y - 1, q - 1, "#e2ddc0"); }
    } else { disc(mx, my, 11, "#ffe08a"); disc(mx, my, 10, "#ffecaa"); disc(mx + 1, my - 1, 8, "#fff6cf"); disc(mx + 2, my - 2, 5, "#fffdf0"); }
  }), 0, 0);

  if (dark) {
    const rand = rng(7);
    for (let i = 0; i < w / 3; i++) {
      const x = Math.round(rand() * w), y = Math.round(rand() * g * 0.62), b = rand(), on = Math.sin(t / 700 + i * 1.7) > 0.75;
      if (calm(x, y) || Math.hypot(x - mx, y - my) < 14) continue;
      px(x, y, on ? P.lampLight : b > 0.6 ? "#cfd3ff" : "#6d6aa8");
      if (b > 0.93 && y > 10) for (const [a, q] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) px(x + a, y + q, on ? "#8f86c0" : "#4a4486");
    }
    const k = (t % 13000) / 800;
    if (t && k < 1) for (let i = 0; i < 6; i++) px(at - 60 - k * 60 + i * 2, 20 + k * 18 - i * 0.6, `rgba(255,250,220,${1 - i / 6})`);
  }

  // nubes
  for (let i = 0; i < Math.ceil(w / 90); i++) {
    const span = w + CLOUD_W + 20, x = ((i * 97 + 30 + t / (380 + i * 60)) % span) - CLOUD_W, y = 1 + ((i * 11) % 19);
    ctx.drawImage(layer(`cloud${i % 3}|${dark}`, CLOUD_W, CLOUD_H, () => cloud(i, C.cloud)), Math.round(x), y);
  }

  ctx.drawImage(layer(`land|${id}`, w, h, () => scenery(w, h, ox, dark)), 0, 0);
  alive(ox + HOUSE, g, t, dark);
  wheel(ox + SHAFT + 16, g - WHEEL, turn, dark);

  if (dark && t) {
    const fr = rng(31);
    for (let i = 0; i < w / 22; i++) {
      const x = fr() * w + Math.sin(t / 900 + i * 2) * 4, y = g - 3 - fr() * 22 + Math.cos(t / 1100 + i) * 2;
      if (Math.sin(t / 420 + i * 2.3) > 0.25) px(x, y, "#e8f57a");
    }
  }
}

/** La cabina, con Adam dentro. */
export function drawCar(ctx: Ctx, blink: boolean, bob: boolean) {
  use(ctx);
  ctx.clearRect(0, 0, 28, CAR_H);
  r(12, 0, 4, 3, P.greyDark); r(8, 3, 12, 2, P.grey);
  r(0, 5, 28, CAR_H - 5, "#a8783a"); r(0, 5, 28, 1, "#f0c869"); r(0, 5, 1, CAR_H - 5, "#d8a94a");
  r(2, 8, 24, CAR_H - 12, "#6b3f35"); r(2, 8, 24, 3, "#4e2c28");
  for (let x = 5; x < 26; x += 5) r(x, 11, 1, CAR_H - 15, "#5e362e");
  r(10, 8, 8, 2, P.lampLight);
  for (const [a, w] of [[0.14, 5], [0.12, 9]]) for (let j = 0; j < 34; j++) r(14 - w - j / 6, 10 + j, w * 2 + j / 3, 1, `rgba(255,200,120,${a * (1 - j / 40)})`);
  adam(7, CAR_H - 4 - 37 + (bob ? 1 : 0), blink);
  r(2, CAR_H - 4, 24, 1, "#d8a94a"); r(0, CAR_H - 1, 28, 1, "#6d4a20");
  // barandilla
  r(2, CAR_H - 17, 24, 1, "#f0c869"); for (const x of [2, 25]) r(x, 8, 1, CAR_H - 12, "#d8a94a");
  for (let x = 4; x < 25; x += 4) r(x, CAR_H - 16, 1, 12, "rgba(216,169,74,.75)");
}

