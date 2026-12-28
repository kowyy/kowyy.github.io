// Láminas disponibles. Para añadir una: crea el componente (copia Lcd.astro), regístralo
// aquí, añade su nombre al enum `plate` de src/content.config.ts y pon `plate: <nombre>`
// en la cabecera del apunte o del proyecto.
import Lcd from "./Lcd.astro";
import Rows from "./Rows.astro";
import Seal from "./Seal.astro";
import Sync from "./Sync.astro";
import Syscalls from "./Syscalls.astro";

export const plates = { lcd: Lcd, sync: Sync, rows: Rows, seal: Seal, syscalls: Syscalls };
export const plateOf = (name?: string) => (name && name in plates ? plates[name as keyof typeof plates] : undefined);
