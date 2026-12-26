#!/usr/bin/env node
// Espejo espacio Anotaciones -> repo dejota2021/anotaciones (GitHub Pages).
//
// Lee la base del espacio en solo lectura, cifra el estado completo con la
// clave del espejo (AES-256-GCM, PBKDF2-SHA256 210k) y lo publica como un
// único archivo datos.js. La página index.html lo descifra en el equipo de
// quien entra. Sin cambios no hay commit; sin servicios externos con cuota:
// solo GitHub Pages sirve la página y el archivo.
//
// Salidas: 0 = publicado o sin cambios · 2 = esperando (aún no hay clave en
// el espacio) · 3 = cambio detectado, esperando ventana anti-rafaga ·
// 1 = error (p. ej. la repo o la llave de despliegue aún no existen).
import { DatabaseSync } from "node:sqlite";
import { createCipheriv, createHash, pbkdf2Sync, randomBytes } from "node:crypto";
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
  "index.html", "datos.js", "favicon.png", "apple-touch-icon.png",
  "logo.png", "og.png", "manifest.webmanifest", "README.md",
  ".gitignore", "tools/espejo.mjs", "tools/ssh-proxy.py",
];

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

let clave, estado;
try {
  const db = new DatabaseSync(DB_PATH, { readOnly: true });
  const tablas = db.prepare(
    "SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
  if (!tablas.includes("sync_state")) {
    salir(2, "esperando: el espacio aún no tiene la tabla del espejo");
  }
  const fila = db.prepare(
    "SELECT value FROM sync_state WHERE key='mirrorClave'").get();
  if (!fila) salir(2, "esperando: abre el espacio una vez para crear la clave");
  clave = String(fila.value).toUpperCase().replace(/[^A-Z0-9]/g, "");

  const folders = db.prepare(
    "SELECT id, name, color FROM folders ORDER BY position ASC, id ASC").all()
    .map((f) => ({ id: f.id, name: f.name, color: f.color }));
  const items = db.prepare(
    "SELECT note_id, text, done FROM note_items ORDER BY position ASC, id ASC").all();
  const notes = db.prepare(
    `SELECT id, folder_id, title, body, kind, color, pinned, updated_at
     FROM notes ORDER BY position ASC, updated_at DESC, id DESC`).all()
    .map((n) => ({
      id: n.id,
      folderId: n.folder_id,
      title: n.title,
      body: n.body,
      kind: n.kind,
      color: n.color,
      pinned: !!n.pinned,
      items: items.filter((i) => i.note_id === n.id)
        .map((i) => ({ text: i.text, done: !!i.done })),
      updatedAt: new Date(n.updated_at).toISOString(),
    }));
  estado = { folders, notes };
  db.close();
} catch (e) {
  if (e && typeof e.code === "number") throw e;
  salir(1, "error leyendo el espacio: " + (e?.message || e));
}

const canonico = JSON.stringify(estado);
const hash = createHash("sha256").update(canonico).update("\0").update(clave).digest("hex");

let previo = {};
try { previo = JSON.parse(fs.readFileSync(ESTADO_FILE, "utf8")); } catch {}

const gitEnv = {
  ...process.env,
  GIT_SSH_COMMAND:
    "ssh -i ~/.ssh/anotaciones-deploy -o IdentitiesOnly=yes -p 443 " +
    "-o StrictHostKeyChecking=accept-new " +
    `-o ProxyCommand='python3 ${path.join(BASE, "tools", "ssh-proxy.py")} %h %p'`,
};
function git(args, check = true) {
  try {
    return execFileSync("git", ["-C", BASE, ...args],
      { env: gitEnv, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  } catch (e) {
    if (check) {
      const err = (e.stderr || e.stdout || e.message || "").toString().trim();
      throw new Error(`git ${args[0]}: ${err.slice(0, 300)}`);
    }
    return null;
  }
}
function repoListo() {
  if (!fs.existsSync(path.join(BASE, ".git"))) return false;
  const sucio = git(["status", "--porcelain", "--", ...PATHS], false);
  if (sucio) return false;
  const ahead = git(["rev-list", "--count", "origin/main..HEAD"], false);
  return ahead === "0";
}

if (previo.hash === hash && fs.existsSync(path.join(BASE, "datos.js"))) {
  if (SIN_PUSH || repoListo()) salir(0, "sin cambios para el espejo");
  // Hay algo local sin subir (push anterior falló): se reintenta abajo.
} else if (
  previo.lastPushAt && Date.now() - previo.lastPushAt < MIN_ENTRE_PUSH_MS
) {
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
  fs.mkdirSync(ESTADO_DIR, { recursive: true });
  fs.writeFileSync(ESTADO_FILE, JSON.stringify(
    { hash, actualizado, lastPushAt: previo.lastPushAt || 0 }, null, 2));
  salir(0, `datos.js generado sin push (${estado.notes.length} notas, ${estado.folders.length} carpetas)`);
}

// Publicar: git push directo con la llave de despliegue, sin tarjetas.
try {
  if (!fs.existsSync(path.join(BASE, ".git"))) {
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
        fs.mkdirSync(ESTADO_DIR, { recursive: true });
        fs.writeFileSync(ESTADO_FILE, JSON.stringify(
          { hash, actualizado: previo.actualizado || actualizado, lastPushAt: Date.now() }, null, 2));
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
      fs.mkdirSync(ESTADO_DIR, { recursive: true });
      fs.writeFileSync(ESTADO_FILE, JSON.stringify(
        { hash, actualizado, lastPushAt: Date.now() }, null, 2));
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
