// Qué hay en cada planta a partir del contenido: habitaciones, cajas y libros. Sin DOM: la
// vista lo calcula al compilar y se lo pasa a los dibujos. Añadir un .mdx basta; aquí no hay
// ningún proyecto ni apunte por su nombre.
import { ROOM_WALLS, WALLS, type Wall } from "./plan";

/** Proyectos con planta propia; los demás van al almacén, y la casa no crece más. */
export const SHOWCASE = 4;
/** Títulos que se listan en el almacén y en la biblioteca, junto al enlace a todos. */
export const LISTED = 3;

export interface Item { x: number; y: number; w: number; h: number; col: string; tag: string }
export interface Room { kind: Kind; seed: number; tenant: number; piece: number; labels: string[]; cover?: string }

interface Project { slug: string; data: { title: string; area: string; stack: string[]; tags: string[]; plate?: string; cover?: string } }
interface Note { slug: string; data: { subject?: string; kind: string } }

const plain = (s: string) => s.normalize("NFD").replace(/[\u0300-\u036f]/g, "");
export function hash(s: string) {
  let h = 2166136261;
  for (const ch of s) h = Math.imul(h ^ ch.codePointAt(0)!, 16777619);
  h = Math.imul(h ^ (h >>> 15), 2246822507);
  return (h ^ (h >>> 13)) >>> 0;
}

// ---------- habitaciones ----------
// El tipo sale del área y, si no dice nada, de las etiquetas y la tecnología (en los dos idiomas).
const KINDS = {
  game: { depth: 0.5, re: /juego|\bgames?\b|unity|godot/ },
  ai: { depth: 1.5, re: /\b(ia|ai|ml)\b|inteligencia|intelligence|machine|learning|neuronal|neural|\bdatos\b|\bdata\b|pytorch|tensorflow/ },
  robot: { depth: 5, re: /robot|hardware|arduino|esp32|electronica|electronics|embebid|embedded|raspberry|firmware/ },
  security: { depth: 1, re: /segur|secur|cripto|crypto|cifrad|encrypt/ },
  web: { depth: 0, re: /\bweb\b|html|css|react|astro|svelte|javascript|typescript|frontend|backend/ },
  system: { depth: 3, re: /sistema|system|kernel|linux|redes|network|servidor|server|paralel|parallel|compila|compiler|rendimiento|performance/ },
  app: { depth: 0, re: /\bapps?\b|android|\bios\b|flutter|\bqt\b|movil|mobile|escritorio|desktop/ },
  workshop: { depth: 2, re: /$^/ },
};
export type Kind = keyof typeof KINDS;
export function kindOf({ data }: Project): Kind {
  for (const s of [data.area, [...data.tags, ...data.stack].join(" · ")]) {
    const hit = (Object.keys(KINDS) as Kind[]).find((k) => KINDS[k].re.test(plain(s).toLowerCase()));
    if (hit) return hit;
  }
  return "workshop";
}

// Profundidad de las plantas dibujadas a mano; las demás la heredan de su tipo
const DRAWN: Record<string, number> = { sync: 0, seal: 1, syscalls: 3, rows: 4 };

/** Los proyectos con planta, de la app a la máquina, cada uno con su dibujo o su habitación. */
export function plan<T extends Project>(work: T[]): { entry: T; id: string; wall: Wall; room?: Room }[] {
  const drawn = new Set<string>();
  // pared, inquilino y adorno salen de la semilla, sin repetir entre plantas mientras haya otros
  const deck = (n: number) => {
    const used = new Set<number>();
    return (v: number) => {
      if (used.size === n) used.clear();
      let i = v % n;
      while (used.has(i)) i = (i + 1) % n;
      used.add(i);
      return i;
    };
  };
  const walls = deck(ROOM_WALLS.length), tenants = deck(5), pieces = deck(3);
  return work
    .map((entry) => {
      const { plate, stack, cover } = entry.data, seed = hash(entry.slug), kind = kindOf(entry);
      if (plate && plate in DRAWN && !drawn.has(plate)) {
        drawn.add(plate);
        return { entry, id: plate, wall: WALLS[plate], depth: DRAWN[plate] };
      }
      const labels = stack.slice(0, 3).map((s) => plain(s).toUpperCase().slice(0, 10).trim());
      return { entry, id: "room", wall: ROOM_WALLS[walls(seed)], room: { kind, seed, labels, cover, tenant: tenants(seed >>> 8), piece: pieces(seed >>> 16) }, depth: KINDS[kind].depth };
    })
    .sort((a, b) => a.depth - b.depth);
}

// ---------- estanterías ----------
export const SHELVES = 4;
export const shelfY = (s: number) => 14 + s * 23;
/** Un color por área o asignatura, sin repetir hasta la novena */
const inks = (groups: string[], palette = INKS) => {
  const all = [...new Set(groups)].sort();
  return (g: string) => palette[all.indexOf(g) % palette.length];
};
const INKS = ["#4fa39a", "#d9583b", "#5b7fd1", "#e2b04a", "#d987a0", "#6fa35b", "#9a77c9", "#e08a4a"];
/** Los mismos tonos en tela oscura, para leer el título en el lomo (página de Apuntes) */
const CLOTHS = ["#1f6660", "#93382a", "#3a5595", "#7d5714", "#8d3d60", "#3a6630", "#5f4594", "#94481a"];
/** Los libros de relleno: los mismos tonos, apagados */
export const OLD = ["#3f4d4a", "#573a33", "#414a63", "#5c4f36", "#573f49", "#46513c", "#4d4259"];

const COLS = 6;
/** Cajas que caben; con más proyectos, se ven las más recientes. */
export const STORE_MAX = COLS * SHELVES;
export function storeCell(i: number) {
  const c = i % COLS;
  return { x: 143 + c * 21 + (c > 2 ? 5 : 0), floor: shelfY(Math.floor(i / COLS)) + 19 };
}
const initials = (title: string) => {
  const words = plain(title).toUpperCase().replace(/[^A-Z0-9 ]+/g, " ").split(" ").filter((w) => w.length > 2 || /\d/.test(w));
  return (words.length > 1 ? words.slice(0, 3).map((w) => w[0]).join("") : (words[0] ?? "?").slice(0, 3));
};
export function boxes(rest: Project[]): Item[] {
  const ink = inks(rest.map((p) => p.data.area));
  return rest.slice(0, STORE_MAX).map((p, i) => {
    const { x, floor } = storeCell(i), h = 13 + (hash(p.slug) % 5);
    return { x: x + (hash(p.slug) >> 4) % 3, y: floor - h, w: 17, h, col: ink(p.data.area), tag: initials(p.data.title) };
  });
}

const group = (n: Note) => n.data.subject ?? n.data.kind;
/** Color del lomo de cada apunte: el mismo tono que su libro en la biblioteca */
export function cloths(all: Note[]) {
  const ink = inks(all.map(group), CLOTHS);
  return (n: Note) => ink(group(n));
}

/** Un libro por apunte, del color de su asignatura. Se paran antes de la escalera. */
export function books(all: Note[]): Item[] {
  const out: Item[] = [], ink = inks(all.map(group));
  let s = 0, x = 142;
  for (const n of all) {
    const v = hash(n.slug), w = 5 + (v % 3), h = 13 + ((v >> 3) % 5);
    if (x + w > 192) { s++; x = 142; }
    if (s === SHELVES) break;
    out.push({ x, y: shelfY(s) + 19 - h, w, h, col: ink(group(n)), tag: "" });
    x += w;
  }
  return out;
}
