import { getCollection, type CollectionEntry } from "astro:content";
import type { Lang } from "../i18n";

// Los borradores (draft: true) solo aparecen con `npm run dev`.
const visible = (e: { data: { draft: boolean } }) => import.meta.env.DEV || !e.data.draft;

// id = "es/slug" o "en/slug" (ver content.config.ts)
export const langOfEntry = (e: { id: string }) => e.id.split("/")[0] as Lang;
export const slugOf = (e: { id: string }) => e.id.split("/").slice(1).join("/");

type Coll = "projects" | "notes";
export type Localized<C extends Coll> = CollectionEntry<C> & { slug: string; lang: Lang; fallback: boolean };

// Entradas en `lang`; si una solo existe en el otro idioma, se usa esa (fallback: true).
async function localized<C extends Coll>(coll: C, lang: Lang): Promise<Localized<C>[]> {
  const all = (await getCollection(coll, visible)) as CollectionEntry<C>[];
  const bySlug = new Map<string, Localized<C>>();
  for (const e of all) {
    const s = slugOf(e), l = langOfEntry(e);
    const prev = bySlug.get(s);
    if (!prev || (prev.lang !== lang && l === lang)) bySlug.set(s, { ...e, slug: s, lang: l, fallback: l !== lang });
  }
  return [...bySlug.values()];
}

export async function projects(lang: Lang) {
  return (await localized("projects", lang)).sort(
    (a, b) => Number(b.data.featured) - Number(a.data.featured) || +b.data.date - +a.data.date,
  );
}

export async function notes(lang: Lang) {
  return (await localized("notes", lang)).sort((a, b) => +b.data.date - +a.data.date);
}

export const readingTime = (body = "") => Math.max(1, Math.round(body.split(/\s+/).length / 220));
