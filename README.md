# Anotaciones — espejo

Copia de solo lectura del espacio **Anotaciones** de Dejota, publicada en
GitHub Pages: https://dejota2021.github.io/anotaciones/

- `index.html` — la página (sin recursos externos, logo morado de favicon y
  de imagen al compartir).
- `datos.js` — el estado completo del espacio, **cifrado** con la clave del
  espejo (AES-256-GCM). Sin la clave no se puede leer nada.
- `tools/espejo.mjs` — el vigilante local: lee el espacio, cifra y sube
  `datos.js` solo cuando algo cambió. Sin servicios con cuota: solo
  GitHub Pages sirve la página y el archivo.

Editar sigue siendo en el espacio; esto solo refleja. La clave se ve y se
cambia en el espacio, botón del espejo (globo) en la barra inferior.

## Puesta en marcha (una sola vez)

1. Crear la repo pública `dejota2021/anotaciones` (la integración de GitHub
   de Muse no puede crear repos: 403).
2. Settings → Pages → Source: `main` / root.
3. Settings → Deploy keys → agregar la llave pública de
   `~/.ssh/anotaciones-deploy.pub` con **Allow write access**.

Con eso el vigilante publica solo en su siguiente revisión.
