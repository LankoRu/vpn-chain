# Статика панели

`panel.css` — свой.

`htmx.min.js` — vendored: [htmx.org 2.0.4](https://htmx.org), MIT. Печатается в
бинарь через `include_str!` (`src/panel/html.rs`), чтобы панель работала без
CDN и без npm-сборки. Обновление:

```bash
curl -sSL -o assets/htmx.min.js https://unpkg.com/htmx.org@2.0.4/dist/htmx.min.js
cargo test --lib panel::html   # проверка, что файл на месте и непустой
```
