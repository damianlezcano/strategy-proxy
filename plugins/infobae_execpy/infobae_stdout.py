#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import requests
from bs4 import BeautifulSoup, NavigableString
from urllib.parse import urljoin, urlparse
from html import escape
from datetime import datetime

BASE = "https://www.infobae.com/"
ARTICLE_RE = re.compile(r"^/[a-z0-9-]+/\d{4}/\d{2}/\d{2}/", re.IGNORECASE)  # /seccion/AAAA/MM/DD/
HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Safari/537.36",
    "Accept-Language": "es-AR,es;q=0.9"
}
IMG_EXT_OK = (".jpg", ".jpeg", ".png", ".gif")

# ---------- util imágenes ----------

def favor_jpeg(u: str | None) -> str | None:
    if not u:
        return None
    u = urljoin(BASE, u)
    # Infobae usa un resizer con filtros:format(webp) -> preferir jpg
    u = re.sub(r"filters:format\(webp\)", "filters:format(jpg)", u)
    u = re.sub(r"\.webp(\?.*)?$", r".jpg\1", u)
    return u

def parse_srcset(srcset: str) -> list[str]:
    out = []
    for part in srcset.split(","):
        url = part.strip().split(" ")[0]
        if url:
            out.append(url)
    return out

def pick_image_url(container: BeautifulSoup) -> str | None:
    """
    Busca una URL de imagen compatible (JPG/PNG/GIF) dentro del contenedor dado.
    Revisa <img>, attributes data-*, srcset y <picture><source>.
    """
    candidates: list[str] = []

    img = container.find("img")
    if img:
        for attr in ("src", "data-src", "data-lazy", "data-original"):
            if img.has_attr(attr):
                candidates.append(img[attr])
        for attr in ("srcset", "data-srcset"):
            if img.has_attr(attr):
                candidates.extend(parse_srcset(img[attr]))

    pict = container.find("picture")
    if pict:
        for src in pict.find_all("source"):
            for attr in ("srcset", "data-srcset"):
                if src.has_attr(attr):
                    candidates.extend(parse_srcset(src[attr]))

    normed: list[str] = []
    for c in candidates:
        u = favor_jpeg(c)
        if u:
            normed.append(u)

    for u in normed:
        p = urlparse(u).path.lower()
        if p.endswith(IMG_EXT_OK):
            return u
    return normed[0] if normed else None

# ---------- scraping portada ----------

def scrape_home(limit=60):
    r = requests.get(BASE, headers=HEADERS, timeout=20)
    r.raise_for_status()
    soup = BeautifulSoup(r.text, "html.parser")

    seen, items = set(), []
    # Tomamos anchors; filtramos solo los que parezcan artículos (ruta /seccion/yyyy/mm/dd/)
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        full = urljoin(BASE, href)
        pu = urlparse(full)
        if pu.netloc not in ("www.infobae.com", "infobae.com"):
            continue
        if not ARTICLE_RE.search(pu.path):
            continue

        # Título
        title = a.get_text(" ", strip=True)
        if not title or len(title) < 6 or full in seen:
            continue

        # Imagen: probamos primero en el propio <a>, luego en el padre
        img_url = pick_image_url(a) or pick_image_url(a.parent) or None

        seen.add(full)
        items.append({"title": title, "url": full, "image": img_url})
        if len(items) >= limit:
            break
    return items

def render_home(items):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    parts = [
        '<!DOCTYPE html>',
        '<html lang="es">',
        '<head>',
        '<meta charset="utf-8">',
        f'<title>Infobae – Portada – {escape(now)}</title>',
        '</head>',
        # Layout: tabla fluida con primera columna fija (imagen)
        '<body bgcolor="#ffffff">',
        f'<h2>Infobae – Portada</h2>',
        '<hr>',
        '<table border="0" cellpadding="6" cellspacing="0" width="100%">'
    ]
    for it in items:
        title_html = escape(it["title"])
        url_html   = escape(it["url"])
        img_html   = escape(it["image"]) if it["image"] else None

        parts.append('<tr valign="top" style="text-align:left">')
        parts.append('<td width="220" style="text-align:left">')
        if img_html:
            parts.append(f'<a href="{url_html}"><img src="{img_html}" alt="imagen" width="200"></a>')
        else:
            parts.append('<div style="width:160px;height:100px;border:1px solid #999;'
                         'text-align:center;line-height:120px;font-size:12px;color:#666">'
                         'sin&nbsp;imagen</div>')
        parts.append('</td>')
        parts.append('<td style="text-align:left">')
        parts.append(f'<a href="{url_html}"><b>{title_html}</b></a>')
        parts.append('</td>')
        parts.append('</tr>')
    parts.append('</table>')
    parts.append('</body></html>')
    return "\n".join(parts)

# ---------- scraping artículo ----------

def first_text(soup, selectors: list[str]) -> str | None:
    for sel in selectors:
        el = soup.select_one(sel)
        if el:
            t = el.get_text(" ", strip=True)
            if t:
                return t
    return None

def get_main_image_from_article(soup: BeautifulSoup) -> str | None:
    # 1) og:image
    og = soup.find("meta", attrs={"property": "og:image"})
    if og and og.get("content"):
        return favor_jpeg(og["content"])
    # 2) figure destacado
    for sel in [
        "figure img",
        ".article-image img",
        "article img"
    ]:
        el = soup.select_one(sel)
        if el and el.get("src"):
            return favor_jpeg(el.get("src"))
        if el and el.has_attr("srcset"):
            urls = parse_srcset(el["srcset"])
            if urls:
                return favor_jpeg(urls[-1])
    return None

def article_paragraphs(soup: BeautifulSoup) -> list[str]:
    # Buscamos contenedor de contenido
    candidates = soup.select("article") or soup.select("[data-qa='article-body']") \
                 or soup.select(".article-content, .entry-content")
    body = candidates[0] if candidates else soup
    out: list[str] = []
    for p in body.find_all(["p", "h2", "blockquote"], recursive=True):
        # Evitar párrafos vacíos / muy cortos redundantes
        txt = p.get_text(" ", strip=True)
        if not txt or len(txt) < 3:
            continue
        out.append(txt)
        if len(out) > 120:  # límite de seguridad
            break
    return out

def scrape_article(url: str) -> dict:
    r = requests.get(url, headers=HEADERS, timeout=25)
    r.raise_for_status()
    soup = BeautifulSoup(r.text, "html.parser")

    title    = first_text(soup, ["h1", "header h1", ".headline", "[data-qa='headline']"])
    subtitle = first_text(soup, ["h2", ".subheadline", ".article-subtitle", "[data-qa='subheadline']"])
    author   = first_text(soup, ["[rel=author]", ".byline a", ".author a", ".byline", ".author"])
    date_txt = first_text(soup, ["time", "time[datetime]", ".date", ".article-date"])

    img = get_main_image_from_article(soup)
    paras = article_paragraphs(soup)

    return {
        "url": url,
        "title": title or url,
        "subtitle": subtitle,
        "author": author,
        "date": date_txt,
        "image": img,
        "paras": paras
    }

def render_article(data: dict) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    parts = [
        '<!DOCTYPE html>',
        '<html lang="es">',
        '<head>',
        '<meta charset="utf-8">',
        f'<title>{escape(data.get("title") or "Artículo")} – {escape(now)}</title>',
        '</head>',
        '<body bgcolor="#ffffff">',
        f'<div><a href="/"><b>&laquo; Volver a la portada</b></a></div>',
        '<hr>',
    ]
    if data.get("title"):
        parts.append(f'<h2>{escape(data["title"])}</h2>')
    if data.get("subtitle"):
        parts.append(f'<p><i>{escape(data["subtitle"])}</i></p>')
    meta_bits = []
    if data.get("author"):
        meta_bits.append(f'Por {escape(data["author"])}')
    if data.get("date"):
        meta_bits.append(escape(data["date"]))
    if meta_bits:
        parts.append(f'<p><small>{" — ".join(meta_bits)}</small></p>')

    if data.get("image"):
        parts.append(f'<p><img src="{escape(data["image"])}" alt="imagen" width="640"></p>')

    parts.append('<hr>')
    for par in data.get("paras", []):
        parts.append(f'<p>{escape(par)}</p>')

    parts.append('<hr>')
    url = escape(data.get("url") or "")
    parts.append(f'<p><small><tt>{url}</tt></small></p>')
    parts.append(f'<div><a href="/"><b>&laquo; Volver a la portada</b></a></div>')
    parts.append('</body></html>')
    return "\n".join(parts)

# ---------- main ----------

def main():
    view = os.environ.get("INFOBAE_VIEW", "").strip()

    if view:
        try:
            doc = scrape_article(view)
            html = render_article(doc)
            print(html)
            return
        except Exception as e:
            # Fallback a portada si falla el artículo
            pass

    items = scrape_home(limit=60)
    print(render_home(items))

if __name__ == "__main__":
    main()
