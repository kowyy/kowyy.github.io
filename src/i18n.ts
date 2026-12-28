// Idiomas de la web. El español va sin prefijo (/proyectos); el inglés, bajo /en
// y con rutas propias (/en/projects). Cada página existe en los dos idiomas: los
// archivos de src/pages/ y src/pages/en/ son envoltorios de src/views/.

export const LANGS = ["es", "en"] as const;
export type Lang = (typeof LANGS)[number];

export const routes = {
  home: { es: "/", en: "/en/" },
  projects: { es: "/proyectos", en: "/en/projects" },
  notes: { es: "/apuntes", en: "/en/notes" },
  about: { es: "/sobre-mi", en: "/en/about" },
  contact: { es: "/contacto", en: "/en/contact" },
  rss: { es: "/rss.xml", en: "/en/rss.xml" },
} as const;
export type Route = keyof typeof routes;

export const langOf = (path: string): Lang => (/^\/en(\/|$)/.test(path) ? "en" : "es");

/** La misma página en el otro idioma (también para /proyectos/slug ↔ /en/projects/slug). */
export function translatePath(path: string, to: Lang): string {
  const from = langOf(path);
  if (from === to) return path;
  const clean = path.replace(/\/$/, "") || "/";
  for (const r of Object.values(routes)) {
    const src = r[from].replace(/\/$/, "") || "/";
    if (clean === src) return r[to];
    if (r !== routes.home && clean.startsWith(src + "/")) return r[to] + clean.slice(src.length);
  }
  return routes.home[to];
}

export const fmtDate = (d: Date, lang: Lang) =>
  d.toLocaleDateString(lang === "en" ? "en-GB" : "es-ES", { year: "numeric", month: "short", timeZone: "UTC" });

const es = {
  siteDesc: "Portfolio de Adam Kowalczyk, estudiante de Ingeniería Informática y en prácticas en Repsol: proyectos, apuntes y artículos.",
  skip: "Saltar al contenido",
  homeLabel: "Inicio",
  navLabel: "Principal",
  nav: { projects: "Proyectos", notes: "Apuntes", about: "Sobre mí", contact: "Contacto" },
  themeToggle: "Cambiar tema claro u oscuro",
  langSwitch: "Read in English",
  langShort: "EN",
  // home
  homeH1: "Adam Kowalczyk: portfolio",
  introLabel: "Presentación",
  hello: "Hola, soy Adam.",
  introHtml:
    'Estudio <b>Ingeniería Informática</b> en la <b class="uc3m">UC3M</b> y soy <b class="repsol">estudiante en prácticas en Repsol</b>. Este es mi portfolio: el rincón donde guardo mis <a href="{projects}" data-nav="pc">proyectos</a>, mis <a href="{notes}" data-nav="shelf">apuntes y artículos</a> y todo lo que voy aprendiendo por el camino. Pasa y toca lo que quieras.',
  seeAll: "Ver todos →",
  recentNotes: "Apuntes recientes",
  featuredProjects: "Proyectos destacados",
  // habitación
  roomLabel: "Mi habitación: elige un objeto para entrar",
  roomNav: "Secciones",
  deskHint: "o pasa el ratón por los objetos.",
  touchHint: "Desliza para ver toda la habitación y toca un objeto.",
  times: ["Hora real", "Mediodía", "Atardecer", "Noche"],
  clockAria: "Cambiar la hora (ahora: {t})",
  catOrange: "Despertar al gato naranja",
  catGrey: "Despertar al gato gris",
  hotspots: {
    pc: { label: "Proyectos", hint: "El ordenador" },
    shelf: { label: "Apuntes y artículos", hint: "La estantería" },
    board: { label: "Sobre mí · CV", hint: "La pizarra" },
    door: { label: "Contacto", hint: "La puerta" },
  },
  // proyectos
  projectsDesc: "Proyectos de Adam Kowalczyk, con su documentación y arquitectura.",
  projectsSub: "Mis proyectos y cómo funcionan por dentro. Filtra por área o tecnología.",
  search: "Buscar",
  searchPh: "Buscar proyectos…",
  area: "Área",
  tech: "Tecnología",
  noMatch: "Nada con esos filtros.",
  clearFilters: "Quitar filtros",
  countOf: "{n} de {total} proyectos",
  moreTech: "{n} más",
  status: { terminado: "terminado", "en curso": "en curso", pausado: "pausado" },
  statusLabel: "Estado",
  date: "Fecha",
  reading: "Lectura",
  code: "Código",
  repo: "Repositorio ↗",
  draft: "borrador",
  translated: "Este texto todavía solo está en {lang}.",
  langName: { es: "español", en: "inglés" },
  // apuntes
  notesTitle: "Apuntes y artículos",
  notesDesc: "Apuntes de exámenes, artículos y notas personales.",
  notesSub: "Lo que escribo para estudiar y entender. Con fórmulas, diagramas y alguna demo interactiva.",
  kindAll: "Todo",
  kinds: { apuntes: "Apuntes", paper: "Artículos", nota: "Notas" },
  kind1: { apuntes: "Apuntes", paper: "Artículo", nota: "Nota" },
  kindGroup: "Tipo",
  other: "Otros",
  emptyShelf: "Todavía no hay nada en la estantería. Pronto habrá apuntes por aquí.",
  subjectLabel: "Materia",
  zoomImage: "Ampliar imagen",
  exit: "Salir",
  prevImage: "Imagen anterior",
  nextImage: "Imagen siguiente",
  tagsLabel: "Etiquetas",
  searchNotesPh: "Buscar apuntes…",
  latest: "Lo último",
  countOfNotes: "{n} de {total} textos",
  minRead: "{n} min",
  // artículo
  onThisPage: "En esta página",
  toc: "Índice",
  articleTools: "Opciones de lectura",
  prevEntry: "Anterior: {t}",
  nextEntry: "Siguiente: {t}",
  readingMode: "Modo lectura",
  sound: "Sonido",
  textSize: "Tamaño de letra",
  close: "Cerrar y volver a {s}",
  // sobre mí
  aboutDesc: "Quién soy, qué estudio y dónde estoy haciendo las prácticas.",
  aboutTitle: "Sobre mí",
  aboutP: [
    "Soy Adam Kowalczyk Holtsova, estudiante del Grado en Ingeniería Informática bilingüe en la Universidad Carlos III de Madrid. Actualmente compagino mis estudios con unas <b>prácticas en Repsol</b>.",
    "Desde pequeño me ha fascinado la tecnología y siempre he sentido curiosidad por entender cómo funcionan las cosas. Todavía estoy explorando en qué área me gustaría especializarme, aunque me interesan especialmente la robótica, la inteligencia artificial y el <em>machine learning</em>, las matemáticas y el desarrollo de software. Disfruto aprendiendo por mi cuenta y llevando mis ideas a la práctica a través de proyectos personales.",
    "Este portfolio es un espacio donde documento mis proyectos para aprender de ellos. Aquí cuento cómo los he desarrollado, qué decisiones he tomado y qué haría diferente si volviera a empezar. También comparto mis apuntes y parte de lo que voy aprendiendo por el camino.",
  ],
  now: "Ahora mismo",
  nowItems: [
    { k: "Trabajo", v: "Estudiante en prácticas en <b>Repsol</b>" },
    { k: "Estudio", v: "Ingeniería Informática en la <b>UC3M</b>" },
    { k: "Vivo en", v: "Madrid" },
  ],
  stackTitle: "Con qué trabajo",
  stackHint: "Sacado de los proyectos de esta web; el número es en cuántos aparece.",
  experience: "Experiencia",
  education: "Formación",
  cv: [
    { section: "experience", title: "Estudiante en prácticas", place: "Repsol", when: "Actualidad" },
    { section: "education", title: "Grado en Ingeniería Informática (bilingüe)", place: "Universidad Carlos III de Madrid · Leganés", when: "Sep 2023 – actualidad" },
    { section: "education", title: "Bachillerato de Ciencias y Tecnología", place: "IES Avalón, Valdemoro · nota media 8,77", when: "Sep 2021 – jun 2023" },
  ],
  // contacto
  contactDesc: "Cómo contactar con Adam Kowalczyk.",
  contactSub: "Si quieres hablar de un proyecto, de mis prácticas en Repsol o de cualquiera de mis apuntes, escríbeme.",
  email: "Correo",
  // 404
  notFound: "No encontrado",
  rssDesc: "Proyectos, apuntes y artículos",
};

type Dict = typeof es;

const en: Dict = {
  siteDesc: "Portfolio of Adam Kowalczyk, Computer Engineering student and intern at Repsol: projects, notes and papers.",
  skip: "Skip to content",
  homeLabel: "Home",
  navLabel: "Main",
  nav: { projects: "Projects", notes: "Notes", about: "About", contact: "Contact" },
  themeToggle: "Toggle light or dark theme",
  langSwitch: "Leer en español",
  langShort: "ES",
  homeH1: "Adam Kowalczyk: portfolio",
  introLabel: "Introduction",
  hello: "Hi, I'm Adam.",
  introHtml:
    'I study <b>Computer Engineering</b> at <b class="uc3m">UC3M</b> and I\'m currently an <b class="repsol">intern at Repsol</b>. This is my portfolio: the corner where I keep my <a href="{projects}" data-nav="pc">projects</a>, my <a href="{notes}" data-nav="shelf">notes and papers</a> and everything I learn along the way. Come in and poke around.',
  seeAll: "See all →",
  recentNotes: "Recent notes",
  featuredProjects: "Featured projects",
  roomLabel: "My room: pick an object to go in",
  roomNav: "Sections",
  deskHint: "or hover over the objects.",
  touchHint: "Swipe to see the whole room and tap an object.",
  times: ["Real time", "Noon", "Sunset", "Night"],
  clockAria: "Change the time (now: {t})",
  catOrange: "Wake up the orange cat",
  catGrey: "Wake up the grey cat",
  hotspots: {
    pc: { label: "Projects", hint: "The computer" },
    shelf: { label: "Notes & papers", hint: "The bookshelf" },
    board: { label: "About · CV", hint: "The whiteboard" },
    door: { label: "Contact", hint: "The door" },
  },
  projectsDesc: "Projects by Adam Kowalczyk, with their documentation and architecture.",
  projectsSub: "What I've built, and how it works inside. Filter by area or technology.",
  search: "Search",
  searchPh: "Search projects…",
  area: "Area",
  tech: "Technology",
  noMatch: "Nothing matches those filters.",
  clearFilters: "Clear filters",
  countOf: "{n} of {total} projects",
  moreTech: "{n} more",
  status: { terminado: "finished", "en curso": "in progress", pausado: "paused" },
  statusLabel: "Status",
  date: "Date",
  reading: "Reading",
  code: "Code",
  repo: "Repository ↗",
  draft: "draft",
  translated: "This text is only available in {lang} for now.",
  langName: { es: "Spanish", en: "English" },
  notesTitle: "Notes & papers",
  notesDesc: "Exam notes, papers and personal notes.",
  notesSub: "What I write to study and understand. With formulas, diagrams and the odd interactive demo.",
  kindAll: "All",
  kinds: { apuntes: "Notes", paper: "Papers", nota: "Jottings" },
  kind1: { apuntes: "Notes", paper: "Paper", nota: "Jotting" },
  kindGroup: "Type",
  other: "Other",
  emptyShelf: "Nothing on the shelf yet. Notes are coming soon.",
  subjectLabel: "Subject",
  zoomImage: "Enlarge image",
  exit: "Exit",
  prevImage: "Previous image",
  nextImage: "Next image",
  tagsLabel: "Tags",
  searchNotesPh: "Search notes…",
  latest: "Latest",
  countOfNotes: "{n} of {total} texts",
  minRead: "{n} min",
  onThisPage: "On this page",
  toc: "Contents",
  articleTools: "Reading options",
  prevEntry: "Previous: {t}",
  nextEntry: "Next: {t}",
  readingMode: "Reading mode",
  sound: "Sound",
  textSize: "Text size",
  close: "Close and go back to {s}",
  aboutDesc: "Who I am, what I study and where I'm interning.",
  aboutTitle: "About me",
  aboutP: [
    "I'm Adam Kowalczyk Holtsova, a Computer Engineering student on the bilingual programme at Universidad Carlos III de Madrid. I'm currently combining my studies with an <b>internship at Repsol</b>.",
    "Ever since I was a kid, I've been fascinated by technology and curious about how things work. I'm still figuring out what I'd like to specialise in, but I'm particularly interested in robotics, artificial intelligence and machine learning, mathematics and software development. I enjoy learning on my own and bringing my ideas to life through personal projects.",
    "I use this portfolio to document my projects and learn from them. I write about how I built them, the decisions I made and what I'd do differently if I started over. I also share my notes and some of what I learn along the way.",
  ],
  now: "Right now",
  nowItems: [
    { k: "Work", v: "Intern at <b>Repsol</b>" },
    { k: "Study", v: "Computer Engineering at <b>UC3M</b>" },
    { k: "Based in", v: "Madrid" },
  ],
  stackTitle: "What I work with",
  stackHint: "Taken from the projects on this site; the number is how many use it.",
  experience: "Experience",
  education: "Education",
  cv: [
    { section: "experience", title: "Intern", place: "Repsol", when: "Present" },
    { section: "education", title: "BSc in Computer Engineering (bilingual)", place: "Universidad Carlos III de Madrid · Leganés", when: "Sep 2023 – present" },
    { section: "education", title: "Science & Technology Baccalaureate", place: "IES Avalón, Valdemoro · GPA 8.77/10", when: "Sep 2021 – Jun 2023" },
  ],
  contactDesc: "How to get in touch with Adam Kowalczyk.",
  contactSub: "If you want to talk about a project, my internship at Repsol or any of my notes, drop me a line.",
  email: "Email",
  notFound: "Not found",
  rssDesc: "Projects, notes and papers",
};

export const dict: Record<Lang, Dict> = { es, en };
export const t = (lang: Lang) => dict[lang];
export const fill = (s: string, vars: Record<string, string | number>) =>
  s.replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? `{${k}}`));
