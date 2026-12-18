import rss from "@astrojs/rss";
import type { APIContext } from "astro";
import { projects, notes } from "../lib/content";

export async function GET(context: APIContext) {
  const items = [
    ...(await projects()).map((p) => ({ title: p.data.title, description: p.data.description, pubDate: p.data.date, link: `/proyectos/${p.id}` })),
    ...(await notes()).map((n) => ({ title: n.data.title, description: n.data.description ?? "", pubDate: n.data.date, link: `/apuntes/${n.id}` })),
  ].sort((a, b) => +b.pubDate - +a.pubDate);
  return rss({ title: "Adam Kowalczyk", description: "Proyectos, apuntes y papers", site: context.site!, items });
}
