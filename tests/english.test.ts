import { readdirSync, readFileSync, statSync } from "node:fs"
import path from "node:path"

import { describe, expect, it } from "vitest"

import { CHECK_DEFINITIONS } from "../src/checks"

const ITALIAN =
  /\b(non|nessun[oa]?|dei|del|dell[aeo]|nel|nella|sul|sull|con|una|uno|gli|che|senza|trovat[ioae]|rilevat[ioae]|presenti|assent[ei]|valid[ao]|scad[ea]|scadenza|giorni|lett[oa]|pagina|dominio|catena|certificato|sito|scansione|richiest[oa]|mancan[ot]|mancanti|forma|segnali|superficie|profilo|inventario|rischio|tempo|risposta|controllo|verifica|confronto|indirizzi|chiave|protocollo|comportamento|piattaforma|possibil[ei]|impossibile|troppi|inserisci|errore|risoluzione|analisi|dopo|esegui|ripeti|puo|piu|gia)\b|[àèéìòù]/i

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const file = path.join(dir, name)
    if (statSync(file).isDirectory()) return sources(file)
    return file.endsWith(".ts") ? [file] : []
  })
}

describe("the core writes English", () => {
  it("has no Italian sentence in its strings", () => {
    const root = path.resolve(__dirname, "../src")
    const found = sources(root).flatMap((file) =>
      readFileSync(file, "utf8")
        .split(/\r?\n/)
        .flatMap((line, index) => {
          const texts = [...line.matchAll(/"([^"]*)"|`([^`]*)`/g)].map((match) => match[1] ?? match[2])
          return texts.filter((text) => ITALIAN.test(text)).map((text) => `${path.relative(root, file)}:${index + 1} ${text}`)
        })
    )
    expect(found).toEqual([])
  })

  it("names every check once", () => {
    const names = CHECK_DEFINITIONS.map((item) => item.name)
    expect(new Set(names).size).toBe(names.length)
  })
})
