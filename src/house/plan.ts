// Medidas y orden de la casa. Sin DOM: lo usan la vista (al compilar) y los dibujos (en el navegador).
export const W = 320;
export const FLOOR_H = 120;
export const ROOM_H = 112;
/** y del suelo dentro de cada planta */
export const FLOOR = 104;
/** x del hueco del ascensor (32 de ancho) */
export const SHAFT = 282;
export const CAR_H = 58;
/** en pantallas estrechas solo se ve la parte derecha de la casa, con este ancho */
export const NARROW = 192;

export interface Wall { base: string; alt: string; trim: string; trimLight: string; pattern: "stripes" | "panels" | "bricks" | "wood" }
export const WALLS: Record<string, Wall> = {
  sync: { base: "#24464f", alt: "#284d57", trim: "#1b363e", trimLight: "#3b6b76", pattern: "stripes" },
  seal: { base: "#2c3d3c", alt: "#354847", trim: "#1f2c2c", trimLight: "#4c6361", pattern: "panels" },
  syscalls: { base: "#392d54", alt: "#3f325c", trim: "#291f40", trimLight: "#5e4d86", pattern: "stripes" },
  rows: { base: "#4d2b2b", alt: "#573232", trim: "#371d20", trimLight: "#7a4a44", pattern: "bricks" },
  notes: { base: "#33402f", alt: "#3b4936", trim: "#242e22", trimLight: "#566a4e", pattern: "wood" },
  store: { base: "#363a4c", alt: "#3e4357", trim: "#262939", trimLight: "#5c637f", pattern: "bricks" },
};

/** Paredes de las habitaciones generadas: se reparten sin repetir mientras queden. */
export const ROOM_WALLS: Wall[] = [
  { base: "#4a3a26", alt: "#524130", trim: "#34281a", trimLight: "#77603f", pattern: "wood" },
  { base: "#26405a", alt: "#2b4763", trim: "#1a2d41", trimLight: "#446a8c", pattern: "stripes" },
  { base: "#4b2c44", alt: "#54334d", trim: "#341d30", trimLight: "#7b4e71", pattern: "panels" },
  { base: "#2a4636", alt: "#304e3d", trim: "#1c3126", trimLight: "#4b7460", pattern: "stripes" },
  { base: "#51342a", alt: "#5a3c31", trim: "#39231c", trimLight: "#80594a", pattern: "bricks" },
  { base: "#34345c", alt: "#3b3b66", trim: "#232342", trimLight: "#585890", pattern: "panels" },
];

/** El trozo de planta con el dibujo, para enseñarla suelta (src/house/stage.ts) */
export const STAGE_X = 134;
export const STAGE_W = 146;
