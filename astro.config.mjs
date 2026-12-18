import { defineConfig } from "astro/config";
import mdx from "@astrojs/mdx";
import sitemap from "@astrojs/sitemap";
import { unified } from "@astrojs/markdown-remark";
import remarkMath from "remark-math";
import rehypeKatex from "rehype-katex";
import remarkObsidian from "./src/plugins/remark-obsidian.mjs";

export default defineConfig({
  site: "https://kowyy.github.io",
  trailingSlash: "ignore",
  // URLs del portfolio anterior (Jekyll/Chirpy), por si hay enlaces compartidos
  redirects: {
    "/posts/Encryption-System": "/proyectos/encryption-system",
    "/posts/Parallelism": "/proyectos/parallelism",
    "/posts/C-Functions": "/proyectos/c-functions",
    "/about": "/sobre-mi",
    "/archives": "/proyectos",
    "/categories": "/proyectos",
    "/tags": "/proyectos",
  },
  integrations: [mdx(), sitemap()],
  markdown: {
    // remark/rehype para KaTeX y los enlaces de Obsidian
    processor: unified({ remarkPlugins: [remarkMath, remarkObsidian], rehypePlugins: [rehypeKatex] }),
    shikiConfig: { themes: { light: "github-light", dark: "github-dark-dimmed" } },
  },
});
