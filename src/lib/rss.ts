import rss from "@astrojs/rss";
import type { APIContext } from "astro";
import { projects, notes } from "./content";
import { t, routes, type Lang } from "../i18n";

// Un feed por idioma: /rss.xml y /en/rss.xml
export const feed = (lang: Lang) => async (context: APIContext) => {
  const items = [
    ...(await projects(lang)).map((p) => ({ title: p.data.title, description: p.data.description, pubDate: p.data.date, link: `${routes.projects[lang]}/${p.slug}` })),
    ...(await notes(lang)).map((n) => ({ title: n.data.title, description: n.data.description ?? "", pubDate: n.data.date, link: `${routes.notes[lang]}/${n.slug}` })),
  ].sort((a, b) => +b.pubDate - +a.pubDate);
  return rss({
    title: "Adam Kowalczyk",
    description: t(lang).rssDesc,
    site: context.site!,
    items,
    customData: `<language>${lang === "en" ? "en-gb" : "es-es"}</language>`,
  });
};
