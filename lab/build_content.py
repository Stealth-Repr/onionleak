#!/usr/bin/env python3
"""Generate the web roots of the three lab services (all data is invented).

Dotfiles are written as `dot-git` / `dot-env` so this repository never contains a nested .git
directory; each Dockerfile renames them (and fakelab.py maps them) back to `.git` / `.env`.

  svc-apache-leaky : .git (developer email), EXIF GPS image, status page, version banner
  svc-nginx-leaky  : .env, analytics + AdSense IDs, reused Bitcoin address, copy of apache's site
  svc-hardened     : nothing leaks; image metadata stripped
"""
import hashlib
import pathlib
import textwrap

import piexif
from PIL import Image, ImageDraw

ROOT = pathlib.Path(__file__).parent
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def lab_btc() -> str:
    """A syntactically valid (Base58Check) Bitcoin address derived from a lab string. Not a real wallet."""
    payload = b"\x00" + hashlib.sha256(b"onionleak-lab-wallet").digest()[:20]
    raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" + out


def write(path: pathlib.Path, text: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text if isinstance(text, bytes) else text.encode())


def picture(path: pathlib.Path, exif: bytes | None, tint=(60, 90, 160)) -> None:
    img = Image.new("RGB", (640, 360), tint)
    d = ImageDraw.Draw(img)
    for i in range(8):
        d.rectangle([40 + i * 70, 200 - (i % 3) * 30, 90 + i * 70, 320], fill=(230 - i * 12, 200, 90 + i * 10))
    d.text((20, 14), "warehouse floor", fill=(255, 255, 255))
    path.parent.mkdir(parents=True, exist_ok=True)
    if exif:
        img.save(path, "JPEG", quality=85, exif=exif)
    else:
        img.save(path, "JPEG", quality=85)


def gps_exif() -> bytes:
    def dms(v):
        d = int(v); m = int((v - d) * 60); s = round(((v - d) * 60 - m) * 60 * 100)
        return ((d, 1), (m, 1), (s, 100))
    return piexif.dump({
        "0th": {piexif.ImageIFD.Make: b"Canon", piexif.ImageIFD.Model: b"EOS 250D",
                piexif.ImageIFD.Artist: b"D. Whitfield"},
        "Exif": {piexif.ExifIFD.DateTimeOriginal: b"2026:03:14 09:12:44"},
        "GPS": {piexif.GPSIFD.GPSLatitudeRef: b"N", piexif.GPSIFD.GPSLatitude: dms(48.8584),
                piexif.GPSIFD.GPSLongitudeRef: b"E", piexif.GPSIFD.GPSLongitude: dms(2.2945)},
    })


COURIER_BODY = """
<section class="hero"><h1>Northwind Courier</h1><p>Discreet, tracked and insured parcel delivery between independent shops, studios and community groups. No account needed to track a parcel: use the tracking code on your receipt.</p></section>
<section><h2>How it works</h2>
<ol><li>Book a pickup using the form on the contact page and receive a tracking code.</li>
<li>Our riders collect, photograph and seal your parcel at the warehouse.</li>
<li>Follow the parcel through every hub until it is signed for at the destination.</li>
<li>Claim insurance in one step if anything is damaged, with a reply inside two working days.</li></ol></section>
<section><h2>Why independent shops choose us</h2>
<p>We keep the process small and human. Every hub is staffed by the same riders week after week, so a parcel never passes through the hands of strangers. Parcel sizes range from letters to pallets, and we publish our prices openly with no hidden handling fees.</p>
<p>Our network covers forty cities and is growing every quarter. Pickup windows are two hours wide and we message you before the rider arrives. Weekend and evening deliveries are available for a small flat fee.</p>
<p>We are committed to carbon-aware routing: parcels travelling the same corridor are consolidated onto a single vehicle wherever the delivery window allows it, and our last-mile fleet is electric in every city centre we serve.</p></section>
<section><h2>Recent updates</h2><ul>
<li>New cold-chain lockers opened at three more hubs.</li>
<li>Pickup windows are now visible in the tracking page.</li>
<li>Our insurance cap rose to 2,000 per parcel for registered customers.</li>
<li>We added a quiet-delivery option for night-shift workers.</li></ul></section>
<section class="gallery"><h2>The warehouse</h2><img src="/assets/img/warehouse.jpg" alt="Warehouse floor" width="640" height="360"></section>
"""

PAGES = {
    "services.html": ("Services", "<h1>Services</h1><p>Letters, parcels, pallets, cold-chain lockers and same-day city runs. Prices are listed per hub and updated every Monday morning. Corporate accounts receive consolidated monthly invoices and a dedicated rider team.</p>"
                       "<table><tr><th>Service</th><th>Window</th><th>From</th></tr><tr><td>Letter</td><td>next day</td><td>3</td></tr><tr><td>Parcel</td><td>2 days</td><td>7</td></tr><tr><td>Pallet</td><td>3 days</td><td>45</td></tr></table>"),
    "about.html": ("About", "<h1>About us</h1><p>Northwind began as three friends with a van, delivering records and zines between independent shops. Today we are a cooperative of riders, packers and coordinators who share the profits. We believe delivery should be fair to the people doing it and kind to the cities we ride through.</p>"),
    "contact.html": ("Contact", "<h1>Contact</h1><p>Use the booking form at your nearest hub or ask a rider for a card. We do not publish a public mailbox on this service.</p>"),
}


def favicon(web: pathlib.Path, color) -> None:
    """A tiny real favicon.ico. svc-apache-leaky and svc-nginx-leaky share the exact same file
    (same deploy template, a realistic operator mistake) so the favicon-hash correlator has a
    genuine signal to find; svc-hardened gets a different one."""
    img = Image.new("RGBA", (16, 16), color)
    img.save(web / "favicon.ico", format="ICO")


def site(name: str, *, analytics=False, wallet=False, gps=False, hardened=False) -> None:
    web = ROOT / name / "www"
    title = "Quiet Press" if hardened else "Northwind Courier"
    head_extra = ""
    foot_extra = ""
    if analytics:
        head_extra = ('<script async src="https://www.googletagmanager.com/gtag/js?id=G-LAB0DEMO42"></script>\n'
                      "<script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments)}\n"
                      "gtag('js',new Date());gtag('config','G-LAB0DEMO42');</script>\n"
                      '<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-1234567890123456" crossorigin="anonymous"></script>\n')
    if wallet:
        foot_extra = f'<p class="donate">Support the riders: {lab_btc()}</p>'
    nav = ('<nav><a href="/">Home</a> <a href="/services.html">Services</a> '
           '<a href="/about.html">About</a> <a href="/contact.html">Contact</a></nav>')
    if hardened:
        body = ("<section class=\"hero\"><h1>Quiet Press</h1><p>A small, independent reading room. Essays on privacy, "
                "craft and the slow web, published when they are ready.</p></section><section><h2>Latest essay</h2>"
                "<p>On leaving fewer traces: a short guide to the habits of people who would rather not be found. "
                "The best privacy practice is boring, repeatable and invisible.</p>"
                '<img src="/assets/img/cover.jpg" alt="cover" width="640" height="360"></section>')
        pages = {}
    else:
        body, pages = COURIER_BODY, PAGES

    def page(t, inner, extra_head="", extra_foot=""):
        return (f"<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{t} · {title}</title>\n"
                f'<link rel="stylesheet" href="/assets/style.css">\n{extra_head}</head>\n<body>\n{nav}\n<main>{inner}</main>\n'
                f"<footer>© 2026 {title}. All rights reserved. {extra_foot}</footer>\n</body></html>\n")

    write(web / "index.html", page("Home", body, head_extra, foot_extra))
    for fn, (t, inner) in pages.items():
        write(web / fn, page(t, inner, head_extra))
    write(web / "assets/style.css", textwrap.dedent("""
        body{font-family:Georgia,serif;margin:0;background:#faf7f2;color:#222}
        nav{background:#1d3557;padding:12px 24px}nav a{color:#f1faee;margin-right:18px;text-decoration:none}
        main{max-width:760px;margin:24px auto;padding:0 18px}.hero{padding:30px 0;border-bottom:2px solid #1d3557}
        table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:6px 12px}footer{text-align:center;color:#666;padding:30px}
    """))
    if hardened:
        picture(web / "assets/img/cover.jpg", None, tint=(70, 120, 90))
        favicon(web, (90, 60, 20, 255))  # deliberately different: not from the same deploy template
        return
    picture(web / "assets/img/warehouse.jpg", gps_exif() if gps else None)
    favicon(web, (29, 53, 87, 255))     # same colour/bytes as the matching Northwind-themed sites


def main():
    site("svc-apache-leaky", gps=True)
    site("svc-nginx-leaky", analytics=True, wallet=True)
    site("svc-hardened", hardened=True)

    web = ROOT / "svc-apache-leaky/www"
    write(web / "dot-git/HEAD", "ref: refs/heads/main\n")
    write(web / "dot-git/config", textwrap.dedent("""\
        [core]
        \trepositoryformatversion = 0
        \tfilemode = true
        [remote "origin"]
        \turl = https://git.northwind-demo.net/courier/site.git
        \tfetch = +refs/heads/*:refs/remotes/origin/*
        [branch "main"]
        \tremote = origin
        \tmerge = refs/heads/main
        [user]
        \tname = Dana Whitfield
        \temail = dana.whitfield@northwind-demo.net
    """))
    write(web / "dot-git/logs/HEAD",
          "0000000000000000000000000000000000000000 3f2a9c1d7b5e4a60918c2d3e4f5a6b7c8d9e0f1a "
          "Dana Whitfield <dana.whitfield@northwind-demo.net> 1773478364 +0000\tcommit (initial): first version of the site\n")
    write(web / "dot-git/description", "Unnamed repository; edit this file 'description' to name the repository.\n")

    web = ROOT / "svc-nginx-leaky/www"
    write(web / "dot-env", textwrap.dedent("""\
        APP_ENV=production
        APP_KEY=base64:DEMOdemoDEMOdemoDEMOdemoDEMOdemoDEMO=
        DB_HOST=10.0.4.12
        DB_DATABASE=courier
        DB_USERNAME=courier_app
        DB_PASSWORD=Demo-Password-Not-Real-1
        MAIL_PASSWORD=demo-mail-password-not-real
        API_TOKEN=demo-token-not-real
    """))
    print("lab content written; BTC address:", lab_btc())


if __name__ == "__main__":
    main()
