// Un único slug para ids de contenido y enlaces [[...]] de Obsidian:
// "Planificación - Tema 1" → "planificacion-tema-1". Los ids son planos (solo el nombre
// del archivo), así las carpetas sirven para ordenar y [[nombre]] funciona como en Obsidian.
export const slug = (s) =>
  s.trim().toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "")
    .replace(/[^a-z0-9]+/g, "-").replace(/(^-|-$)/g, "");
