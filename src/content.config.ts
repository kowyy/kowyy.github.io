import { defineCollection } from "astro:content";
import { glob } from "astro/loaders";
import { z } from "astro/zod";
import { basename, extname } from "node:path";
import { slug } from "./lib/slug.mjs";

// id = nombre del archivo en slug, sin carpetas (ver src/lib/slug.mjs)
const generateId = ({ entry }: { entry: string }) => slug(basename(entry, extname(entry)));

const projects = defineCollection({
  loader: glob({ pattern: "**/*.{md,mdx}", base: "./src/content/projects", generateId }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    date: z.coerce.date(),
    // Área: para filtrar (p. ej. "Sistemas", "Seguridad", "Apps")
    area: z.string(),
    stack: z.array(z.string()).default([]),
    tags: z.array(z.string()).default([]),
    status: z.enum(["terminado", "en curso", "pausado"]).default("terminado"),
    featured: z.boolean().default(false),
    repo: z.string().url().optional(),
    cover: z.string().optional(),
    // Los borradores solo se ven con `npm run dev`
    draft: z.boolean().default(false),
  }),
});

const notes = defineCollection({
  loader: glob({ pattern: "**/*.{md,mdx}", base: "./src/content/notes", generateId }),
  schema: z.object({
    title: z.string(),
    description: z.string().optional(),
    date: z.coerce.date(),
    kind: z.enum(["apuntes", "paper", "nota"]).default("apuntes"),
    subject: z.string().optional(),
    tags: z.array(z.string()).default([]),
    draft: z.boolean().default(false),
  }),
});

export const collections = { projects, notes };
