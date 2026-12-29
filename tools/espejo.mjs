#!/usr/bin/env node
// Espejo espacio Anotaciones <-> repo dejota2021/anotaciones (GitHub Pages).
//
// Ida: lee la base del espacio, cifra el estado completo con la clave del
// espejo (AES-256-GCM, PBKDF2-SHA256 210k) y lo publica como datos.js. La
// página index.html lo descifra en el equipo de quien entra.
//
// Vuelta (26 dic 2026, pedido de Dejota: editar desde la página): la página
// guarda las ediciones cifradas con la misma clave en ediciones.js, usando
// una llave de GitHub que vive solo en su equipo. Este vigilante las trae,
// las descifra y las aplica a la base del espacio; luego republica datos.js
// y la página confirma sola. Sin la clave no se puede forjar una edición:
// AES-GCM rechaza cualquier archivo que no venga cifrado con ella.
//
// Cada edición es una operación con id propio; las ya aplicadas quedan
// anotadas en sync_state y nunca se aplican dos veces. Si el espacio tiene
// una versión más nueva de la nota, manda la más nueva (última escritura).
// Las notas creadas en la página traen un id de cliente; el mapa
// cliente->id real vive en sync_state y viaja en datos.js para que la
// página reconozca su nota ya guardada en el espacio.
//
// Salidas: 0 = publicado o sin cambios · 2 = esperando (aún no hay clave en
// el espacio) · 3 = cambio detectado, esperando ventana anti-rafaga ·
// 1 = error (p. ej. la repo o la llave de despliegue aún no existen).
import { DatabaseSync } from "node:sqlite";
import {
  createCipheriv, createDecipheriv, createHash, pbkdf2Sync, randomBytes,
} from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const BASE = process.env.ANOTACIONES_REPO_DIR ||
  path.join(os.homedir(), "workspace", "anotaciones-repo");
const DB_PATH = process.env.ANOTACIONES_DB ||
  path.join(os.homedir(), "workspace", "ts-spaces", "anotaciones", "app.db");
const SIN_PUSH = process.env.ESPEJO_SIN_PUSH === "1";
const ESTADO_DIR = path.join(BASE, "tools", ".estado");
const ESTADO_FILE = path.join(ESTADO_DIR, "ultimo.json");
const MIN_ENTRE_PUSH_MS = 30_000;
const PATHS = [
  "index.html", "datos.js", "ediciones.js", "favicon.png",
  "apple-touch-icon.png", "logo.png", "og.png", "manifest.webmanifest",
  "README.md", ".gitignore", "tools/espejo.mjs", "tools/ssh-proxy.py",
];
const COLORES = new Set([
  "default", "rojo", "naranja", "mostaza", "verde", "turquesa", "azul",
  "marino", "morado", "rosa", "marron", "negro",
]);

function salir(code, msg) {
  console.log(msg);
  process.exit(code);
}

// Candado simple para que dos corridas no se pisen.
const lockPath = "/tmp/espejo-anotaciones.lock";
try {
  const st = fs.statSync(lockPath);
  if (Date.now() - st.mtimeMs > 10 * 60_000) fs.unlinkSync(lockPath);
} catch {}
let lockFd;
try {
  lockFd = fs.openSync(lockPath, "wx");
} catch {
  salir(0, "otra corrida en curso; salgo");
}
process.on("exit", () => {
  try { fs.closeSync(lockFd); fs.unlinkSync(lockPath); } catch {}
});

if (!fs.existsSync(DB_PATH)) salir(2, "esperando: no existe la base del espacio");

let previo = {};
try { previo = JSON.parse(fs.readFileSync(ESTADO_FILE, "utf8")); } catch {}
function guardarPrevio(extra) {
  fs.mkdirSync(ESTADO_DIR, { recursive: true });
  fs.writeFileSync(ESTADO_FILE, JSON.stringify({ ...previo, ...extra }, null, 2));
  previo = { ...previo, ...extra };
}

const gitEnv = {
  ...process.env,
  GIT_SSH_COMMAND:
    "ssh -i ~/.ssh/anotaciones-deploy -o IdentitiesOnly=yes -p 443 " +
    "-o StrictHostKeyChecking=accept-new " +
    `-o ProxyCommand='python3 ${path.join(BASE, "tools", "ssh-proxy.py")} %h %p'`,
};
function git(args, check = true) {
  try {
    return execFileSync("git", ["-C", BASE, ...args], {
      env: gitEnv, encoding: "utf8", maxBuffer: 64 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch (e) {
    if (check) {
      const err = (e.stderr || e.stdout || e.message || "").toString().trim();
      throw new Error(`git ${args[0]}: ${err.slice(0, 300)}`);
    }
    return null;
  }
}
const HAY_GIT = fs.existsSync(path.join(BASE, ".git"));
function repoListo() {
  if (!HAY_GIT) return false;
  const sucio = git(["status", "--porcelain", "--", ...PATHS], false);
  if (sucio) return false;
  const ahead = git(["rev-list", "--count", "origin/main..HEAD"], false);
  return ahead === "0";
}

// Traer lo que haya en GitHub (ediciones de la página) antes de decidir.
// Si el árbol local está limpio, avanzar en línea recta; si hay cambios
// locales sin subir, no tocar nada: la publicación rebasa después.
if (HAY_GIT && !SIN_PUSH) {
  git(["fetch", "origin", "main"], false);
  const sucio = git(["status", "--porcelain", "--", ...PATHS], false);
  if (!sucio) git(["merge", "--ff-only", "origin/main"], false);
}

// Contenido de ediciones.js: primero el de origin/main (lo último que subió
// la página), si no el archivo local.
function leerEdiciones() {
  if (HAY_GIT) {
    const remoto = git(["show", "origin/main:ediciones.js"], false);
    if (remoto) return remoto;
  }
  const local = path.join(BASE, "ediciones.js");
  if (fs.existsSync(local)) return fs.readFileSync(local, "utf8");
  return null;
}

function descifrarPaquete(texto, clave) {
  const ini = texto.indexOf("="), fin = texto.lastIndexOf(";");
  const paquete = JSON.parse(texto.slice(ini + 1, fin));
  const sal = Buffer.from(paquete.sal, "base64");
  const iv = Buffer.from(paquete.iv, "base64");
  const cifrado = Buffer.from(paquete.datos, "base64");
  const llave = pbkdf2Sync(clave, sal, 210000, 32, "sha256");
  const decipher = createDecipheriv("aes-256-gcm", llave, iv);
  decipher.setAuthTag(cifrado.subarray(cifrado.length - 16));
  const claro = Buffer.concat([
    decipher.update(cifrado.subarray(0, cifrado.length - 16)),
    decipher.final(),
  ]);
  return JSON.parse(claro.toString("utf8"));
}

function texto(v, max) {
  return typeof v === "string" ? v.slice(0, max) : "";
}

// Tamaño y fuente de letra selectivos: rangos [inicio, fin) por
// campo con escala en % (100 = normal) y/o fuente propia (sin
// fuente manda la base). Se sanea igual que en el espacio antes de
// tocar la base o publicar.
const FUENTES = new Set([
  "maquina", "courier", "vintage", "mono",
  "serif", "clasica", "manuscrita", "limpia",
]);
function sanearFormatos(raw) {
  if (!Array.isArray(raw)) return [];
  const limpios = [];
  for (const f of raw.slice(0, 500)) {
    if (!f || !["titulo", "cuerpo", "item"].includes(f.campo)) continue;
    const inicio = Math.trunc(Number(f.inicio));
    const fin = Math.trunc(Number(f.fin));
    const escala = Math.trunc(Number(f.escala));
    const fuente = FUENTES.has(f.fuente) ? f.fuente : undefined;
    if (!Number.isFinite(inicio) || !Number.isFinite(fin) ||
        !Number.isFinite(escala)) continue;
    if (inicio < 0 || fin <= inicio || fin > 50000) continue;
    if (escala < 40 || escala > 300) continue;
    if (escala === 100 && !fuente) continue;
    const limpio = { campo: f.campo, inicio, fin, escala };
    if (fuente) limpio.fuente = fuente;
    if (f.campo === "item") {
      const item = Math.trunc(Number(f.item ?? 0));
      if (!Number.isFinite(item) || item < 0 || item > 499) continue;
      limpio.item = item;
    }
    limpios.push(limpio);
  }
  return limpios;
}

function hayColumnaFormatos(db) {
  try {
    return db.prepare("PRAGMA table_info(notes)").all()
      .some((c) => c.name === "formatos");
  } catch {
    return false;
  }
}

// Aplica las operaciones de la página a la base. Devuelve cuántas entraron.
function aplicarEdiciones(db, ops) {
  const leerSync = (key, defecto) => {
    const fila = db.prepare("SELECT value FROM sync_state WHERE key = ?").get(key);
    try { return fila ? JSON.parse(fila.value) : defecto; } catch { return defecto; }
  };
  const aplicadas = new Set(leerSync("mirrorAppliedOps", []));
  const mapaClientes = leerSync("mirrorClientIds", {});
  const carpetas = new Set(
    db.prepare("SELECT id FROM folders").all().map((f) => f.id));
  let entraron = 0;

  db.exec("BEGIN IMMEDIATE");
  try {
    for (const op of ops) {
      if (!op || typeof op.id !== "string" || aplicadas.has(op.id)) continue;
      aplicadas.add(op.id);

      if (op.tipo === "borrar") {
        const ts = Date.parse(op.ts || "");
        let realId = typeof op.notaId === "number" ? op.notaId : null;
        if (realId === null && typeof op.clientId === "string") {
          realId = mapaClientes[op.clientId] ?? null;
        }
        if (realId === null) continue;
        const fila = db.prepare(
          "SELECT updated_at FROM notes WHERE id = ?").get(realId);
        if (!fila) continue;
        // Si el espacio la editó después del borrado, manda el espacio.
        if (Number.isFinite(ts) && fila.updated_at > ts) continue;
        db.prepare("DELETE FROM note_items WHERE note_id = ?").run(realId);
        db.prepare("DELETE FROM notes WHERE id = ?").run(realId);
        entraron++;
        continue;
      }

      if (op.tipo === "carpeta" && op.carpeta) {
        // Carpeta revivida al deshacer su eliminación en la página:
        // entra con su mismo id, nombre y color; el orden lo pone
        // la operación ordenCarpetas que la acompaña.
        const id = typeof op.carpeta.id === "number" ? op.carpeta.id : null;
        const nombre = texto(op.carpeta.name, 80).trim();
        if (id === null || !nombre) continue;
        const color = COLORES.has(op.carpeta.color) ? op.carpeta.color : "default";
        if (carpetas.has(id)) {
          db.prepare("UPDATE folders SET name = ?, color = ? WHERE id = ?")
            .run(nombre, color, id);
        } else {
          const tope = db.prepare(
            "SELECT MAX(position) AS p FROM folders").get();
          db.prepare(
            `INSERT INTO folders (id, name, color, position, created_at)
             VALUES (?, ?, ?, ?, ?)`).run(
            id, nombre, color, (tope?.p ?? -1) + 1, Date.now());
          carpetas.add(id);
        }
        entraron++;
        continue;
      }

      if (op.tipo === "borrarCarpeta") {
        // Eliminar una carpeta desde la página (basurita al
        // arrastrar): sus notas quedan sin carpeta, no se borran.
        const folderId = typeof op.folderId === "number" ? op.folderId : null;
        if (folderId === null || !carpetas.has(folderId)) continue;
        db.prepare("UPDATE notes SET folder_id = NULL WHERE folder_id = ?")
          .run(folderId);
        db.prepare("DELETE FROM folders WHERE id = ?").run(folderId);
        carpetas.delete(folderId);
        entraron++;
        continue;
      }

      if (op.tipo === "ordenCarpetas" && Array.isArray(op.ids)) {
        const poner = db.prepare(
          "UPDATE folders SET position = ? WHERE id = ?");
        let posicion = 0;
        for (const id of op.ids.slice(0, 500)) {
          if (typeof id !== "number" || !carpetas.has(id)) continue;
          poner.run(posicion++, id);
        }
        if (posicion > 0) entraron++;
        continue;
      }

      if (op.tipo === "orden" && Array.isArray(op.ids)) {
        // Orden manual desde la página: posiciones según la lista completa.
        const poner = db.prepare("UPDATE notes SET position = ? WHERE id = ?");
        let posicion = 0;
        for (const id of op.ids.slice(0, 2000)) {
          const realId = typeof id === "number" ? id
            : typeof id === "string" ? (mapaClientes[id] ?? null) : null;
          if (realId === null) continue;
          poner.run(posicion++, realId);
        }
        if (posicion > 0) entraron++;
        continue;
      }

      if (op.tipo !== "nota" || !op.nota) continue;
      const n = op.nota;
      const updatedAt = Date.parse(n.updatedAt || "");
      if (!Number.isFinite(updatedAt)) continue;
      const folderId = carpetas.has(n.folderId) ? n.folderId : null;
      const kind = n.kind === "lista" ? "lista" : "texto";
      const color = COLORES.has(n.color) ? n.color : "default";
      const items = (Array.isArray(n.items) ? n.items : [])
        .slice(0, 500)
        .map((i) => ({ text: texto(i?.text, 2000), done: !!i?.done }))
        .filter((i) => i.text.trim().length > 0);
      const valores = {
        folderId,
        title: texto(n.title, 300),
        body: texto(n.body, 50000),
        kind,
        color,
        formatos: JSON.stringify(sanearFormatos(n.formatos)),
        pinned: n.pinned ? 1 : 0,
        updatedAt,
      };
      const conFormatos = hayColumnaFormatos(db);

      let realId = typeof n.id === "number" ? n.id : null;
      const clientId = typeof n.id === "string" ? n.id.slice(0, 80) : null;
      if (realId === null && clientId) realId = mapaClientes[clientId] ?? null;

      const existente = realId === null ? null : db.prepare(
        "SELECT id, pinned, updated_at FROM notes WHERE id = ?").get(realId);

      if (!existente) {
        // Nota nueva desde la página: entra arriba, como en el espacio.
        // Si trae id numérico y ya no existe, es una nota revivida al
        // deshacer su eliminación: entra con su mismo id.
        const tope = db.prepare(
          "SELECT MIN(position) AS p FROM notes").get();
        const revivida = typeof n.id === "number" ? n.id : null;
        const info = conFormatos
          ? db.prepare(
              `INSERT INTO notes (${revivida === null ? "" : "id, "}folder_id,
                 title, body, kind, color, formatos,
                 pinned, position, created_at, updated_at)
               VALUES (${revivida === null ? "" : "?, "}?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
              ...(revivida === null ? [] : [revivida]),
              valores.folderId, valores.title, valores.body, valores.kind,
              valores.color, valores.formatos, valores.pinned,
              (tope?.p ?? 0) - 1, updatedAt, updatedAt)
          : db.prepare(
              `INSERT INTO notes (${revivida === null ? "" : "id, "}folder_id,
                 title, body, kind, color, pinned,
                 position, created_at, updated_at)
               VALUES (${revivida === null ? "" : "?, "}?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
              ...(revivida === null ? [] : [revivida]),
              valores.folderId, valores.title, valores.body, valores.kind,
              valores.color, valores.pinned,
              (tope?.p ?? 0) - 1, updatedAt, updatedAt);
        realId = Number(info.lastInsertRowid);
        if (clientId) mapaClientes[clientId] = realId;
      } else {
        // Última escritura manda: si el espacio tiene algo más nuevo, se
        // respeta y la página lo verá al refrescar.
        if (existente.updated_at > updatedAt) continue;
        let position = null;
        if (valores.pinned && !existente.pinned) {
          const tope = db.prepare(
            "SELECT MIN(position) AS p FROM notes").get();
          position = (tope?.p ?? 0) - 1;
        }
        db.prepare(
          `UPDATE notes SET folder_id = ?, title = ?, body = ?, kind = ?,
             color = ?, ${conFormatos ? "formatos = ?, " : ""}pinned = ?,
             updated_at = ?
             ${position === null ? "" : ", position = ?"}
           WHERE id = ?`).run(
          valores.folderId, valores.title, valores.body, valores.kind,
          valores.color,
          ...(conFormatos ? [valores.formatos] : []),
          valores.pinned, valores.updatedAt,
          ...(position === null ? [] : [position]), realId);
        if (clientId) mapaClientes[clientId] = realId;
      }
      db.prepare("DELETE FROM note_items WHERE note_id = ?").run(realId);
      const insertar = db.prepare(
        "INSERT INTO note_items (note_id, text, done, position) VALUES (?, ?, ?, ?)");
      items.forEach((item, i) =>
        insertar.run(realId, item.text, item.done ? 1 : 0, i));
      entraron++;
    }

    const guardarSync = db.prepare(
      `INSERT INTO sync_state (key, value) VALUES (?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value`);
    guardarSync.run("mirrorAppliedOps",
      JSON.stringify([...aplicadas].slice(-1000)));
    guardarSync.run("mirrorClientIds", JSON.stringify(mapaClientes));
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
  return entraron;
}

function leerEstado(db) {
  let mapaClientes = {};
  const filaMapa = db.prepare(
    "SELECT value FROM sync_state WHERE key = 'mirrorClientIds'").get();
  try { mapaClientes = filaMapa ? JSON.parse(filaMapa.value) : {}; } catch {}
  const clientePorId = new Map(
    Object.entries(mapaClientes).map(([cliente, id]) => [id, cliente]));
  const folders = db.prepare(
    "SELECT id, name, color FROM folders ORDER BY position ASC, id ASC").all()
    .map((f) => ({ id: f.id, name: f.name, color: f.color }));
  const items = db.prepare(
    "SELECT note_id, text, done FROM note_items ORDER BY position ASC, id ASC").all();
  const conFormatos = hayColumnaFormatos(db);
  const notes = db.prepare(
    `SELECT id, folder_id, title, body, kind, color,
       ${conFormatos ? "formatos, " : ""}pinned, updated_at
     FROM notes ORDER BY position ASC, updated_at DESC, id DESC`).all()
    .map((n) => ({
      id: n.id,
      ...(clientePorId.has(n.id) ? { clientId: clientePorId.get(n.id) } : {}),
      folderId: n.folder_id,
      title: n.title,
      body: n.body,
      kind: n.kind,
      color: n.color,
      formatos: (() => {
        try { return sanearFormatos(JSON.parse(n.formatos || "[]")); }
        catch { return []; }
      })(),
      pinned: !!n.pinned,
      items: items.filter((i) => i.note_id === n.id)
        .map((i) => ({ text: i.text, done: !!i.done })),
      updatedAt: new Date(n.updated_at).toISOString(),
    }));
  return { folders, notes };
}

let clave, estado, edicionesAplicadas = 0, edicionesHash = previo.edicionesHash || null;
try {
  const db = new DatabaseSync(DB_PATH);
  // El espacio puede estar escribiendo justo cuando pasa el vigilante
  // (cada 15 s): esperar a que suelte la base en vez de fallar con
  // "database is locked" y despertar una falsa alarma.
  db.exec("PRAGMA busy_timeout = 10000;");
  const tablas = db.prepare(
    "SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
  if (!tablas.includes("sync_state")) {
    salir(2, "esperando: el espacio aún no tiene la tabla del espejo");
  }
  const fila = db.prepare(
    "SELECT value FROM sync_state WHERE key='mirrorClave'").get();
  if (!fila) salir(2, "esperando: abre el espacio una vez para crear la clave");
  clave = String(fila.value).toUpperCase().replace(/[^A-Z0-9]/g, "");

  // Canal de vuelta: aplicar ediciones nuevas de la página, si las hay.
  const textoEdiciones = leerEdiciones();
  if (textoEdiciones) {
    const hashEdiciones = createHash("sha256").update(textoEdiciones).digest("hex");
    if (hashEdiciones !== previo.edicionesHash) {
      try {
        const paquete = descifrarPaquete(textoEdiciones, clave);
        const ops = Array.isArray(paquete?.ops) ? paquete.ops.slice(0, 500) : [];
        edicionesAplicadas = aplicarEdiciones(db, ops);
        edicionesHash = hashEdiciones;
        if (edicionesAplicadas > 0) {
          console.log(`ediciones de la página aplicadas: ${edicionesAplicadas}`);
        }
      } catch (e) {
        // Archivo ilegible o cifrado con otra clave: se ignora, no se
        // aplica nada a medias y el espejo sigue publicando lo del espacio.
        console.log("ediciones.js no se pudo aplicar: " + (e?.message || e));
      }
    }
  }

  estado = leerEstado(db);
  db.close();
} catch (e) {
  if (e && typeof e.code === "number") throw e;
  const mensaje = String(e?.message || e);
  // Base ocupada pese a la espera: no es un fallo del espejo, es el espacio
  // escribiendo. Salir como "esperando" (3) y reintentar en la próxima
  // pasada del vigilante, sin avisar.
  if (/database (table )?is locked/i.test(mensaje)) {
    salir(3, "esperando: la base del espacio está ocupada un momento");
  }
  salir(1, "error leyendo el espacio: " + mensaje);
}

const canonico = JSON.stringify(estado);
const hash = createHash("sha256").update(canonico).update("\0").update(clave).digest("hex");

if (previo.hash === hash && fs.existsSync(path.join(BASE, "datos.js"))) {
  if (edicionesHash !== previo.edicionesHash) guardarPrevio({ edicionesHash });
  if (SIN_PUSH || repoListo()) salir(0, "sin cambios para el espejo");
  // Hay algo local sin subir (push anterior falló): se reintenta abajo.
} else if (
  edicionesAplicadas === 0 &&
  previo.lastPushAt && Date.now() - previo.lastPushAt < MIN_ENTRE_PUSH_MS
) {
  // Las ediciones de la página no esperan ventana: se publican de una para
  // que la página confirme. Los cambios del espacio sí esperan 30 s.
  salir(3, "cambio detectado; esperando ventana para no quemar despliegues");
}

// Cifrar el estado completo.
const sal = randomBytes(16);
const iv = randomBytes(12);
const llave = pbkdf2Sync(clave, sal, 210000, 32, "sha256");
const cipher = createCipheriv("aes-256-gcm", llave, iv);
const cifrado = Buffer.concat([
  cipher.update(canonico, "utf8"), cipher.final(), cipher.getAuthTag(),
]);
const actualizado = new Date().toISOString();
const paquete = {
  v: 1,
  actualizado,
  sal: sal.toString("base64"),
  iv: iv.toString("base64"),
  datos: cifrado.toString("base64"),
};
fs.writeFileSync(path.join(BASE, "datos.js"),
  "window.__ESPEJO=" + JSON.stringify(paquete) + ";\n");

if (SIN_PUSH) {
  guardarPrevio({ hash, actualizado, edicionesHash, lastPushAt: previo.lastPushAt || 0 });
  salir(0, `datos.js generado sin push (${estado.notes.length} notas, ${estado.folders.length} carpetas)`);
}

// Publicar: git push directo con la llave de despliegue, sin tarjetas.
try {
  if (!HAY_GIT) {
    git(["init", "-b", "main"]);
    git(["remote", "add", "origin",
      "ssh://git@ssh.github.com/dejota2021/anotaciones.git"]);
    git(["config", "user.name", "espejo-anotaciones"]);
    git(["config", "user.email", "espejo@dejota.art"]);
    // Adoptar el historial remoto (README inicial) sin pisar lo local.
    if (git(["fetch", "origin", "main"], false) !== null) {
      git(["reset", "--soft", "origin/main"], false);
    }
  } else {
    git(["fetch", "origin", "main"], false);
    if (git(["rebase", "origin/main"], false) === null) {
      git(["rebase", "--abort"], false);
    }
  }

  // Sello anti-caché (29 dic 2026): si index.html cambió de verdad
  // (sin contar el sello), se le pone sello nuevo para que la página
  // abierta en un equipo con caché se recargue sola a la versión nueva.
  try {
    const rutaIndex = path.join(BASE, "index.html");
    const actual = fs.readFileSync(rutaIndex, "utf8");
    const sinSello = (t) => t.replace(/__BUILD="[^"]*"/, '__BUILD=""');
    const enHead = git(["show", "HEAD:index.html"], false);
    if (enHead === null || sinSello(actual) !== sinSello(enHead)) {
      const sellado = actual.replace(/__BUILD="[^"]*"/,
        `__BUILD="${actualizado}"`);
      if (sellado !== actual) fs.writeFileSync(rutaIndex, sellado);
    }
  } catch { /* sin sello la página sigue funcionando igual */ }

  const presentes = PATHS.filter((p) =>
    fs.existsSync(path.join(BASE, p)) ||
    (git(["ls-files", "--", p], false) || "").length > 0);

  for (let intento = 0; intento < 3; intento++) {
    git(["add", "-A", "--", ...presentes]);
    const staged = git(["diff", "--cached", "--quiet"], false);
    // diff --quiet sale 0 sin cambios (execFileSync no lanza) y 1 con
    // cambios (lanza y check=false devuelve null).
    if (staged !== null) {
      const ahead = git(["rev-list", "--count", "origin/main..HEAD"], false);
      if (!ahead || ahead === "0") {
        guardarPrevio({
          hash, edicionesHash,
          actualizado: previo.actualizado || actualizado,
          lastPushAt: Date.now(),
        });
        salir(0, "git: sin cambios que subir");
      }
    } else {
      const r = git(["commit", "-m",
        `Espejo Anotaciones ${actualizado.slice(0, 16).replace("T", " ")}`], false);
      if (r === null) { // carrera con otro commit: reintentar
        continue;
      }
    }
    if (git(["push", "origin", "main"], false) !== null) {
      guardarPrevio({ hash, actualizado, edicionesHash, lastPushAt: Date.now() });
      salir(0, `espejo publicado (${estado.notes.length} notas, ${estado.folders.length} carpetas)`);
    }
    git(["fetch", "origin", "main"], false);
    if (git(["rebase", "origin/main"], false) === null) {
      git(["rebase", "--abort"], false);
      salir(1, "git push rechazado y rebase con conflicto; repo limpio sin empujar");
    }
  }
  salir(1, "no se pudo publicar tras 3 intentos (¿repo creada y llave agregada?)");
} catch (e) {
  salir(1, "error publicando: " + (e?.message || e));
}
