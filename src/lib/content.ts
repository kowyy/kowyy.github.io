import { getCollection } from "astro:content";

// Los borradores (draft: true) solo aparecen con `npm run dev`.
const visible = (e: { data: { draft: boolean } }) => import.meta.env.DEV || !e.data.draft;

export async function projects() {
  return (await getCollection("projects", visible)).sort(
    (a, b) => Number(b.data.featured) - Number(a.data.featured) || +b.data.date - +a.data.date,
  );
}

export async function notes() {
  return (await getCollection("notes", visible)).sort((a, b) => +b.data.date - +a.data.date);
}

export const fmtDate = (d: Date) =>
  d.toLocaleDateString("es-ES", { year: "numeric", month: "short", timeZone: "UTC" });

export const readingTime = (body = "") => Math.max(1, Math.round(body.split(/\s+/).length / 220));
