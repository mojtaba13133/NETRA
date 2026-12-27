"""Build the standalone offline handbook from the same lessons as the WPF app."""
from html import escape
from pathlib import Path
import csv
from base64 import b64encode

root = Path(__file__).resolve().parents[1]
with (root / "src/NetWatch/Resources/guide.tsv").open(encoding="utf-8") as file:
    rows = list(csv.reader(file, delimiter="\t", quoting=csv.QUOTE_NONE))

labels = {
    "en": ("Help & training", "Find a topic or keyword", "Try this", "A practical example", "Before you decide", "No matching lessons", "Print", "Contents"),
    "fa": ("راهنما و آموزش", "جست‌وجوی عنوان یا کلمه", "این کار را امتحان کنید", "مثال عملی", "پیش از تصمیم‌گیری", "درسی پیدا نشد", "چاپ", "فهرست"),
    "ar": ("الدليل والتدريب", "ابحث عن موضوع أو كلمة", "جرّب هذه الخطوات", "مثال عملي", "قبل اتخاذ القرار", "لم يُعثر على دروس", "طباعة", "الفهرس")
}
page = ["""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:">
<title>NETRA · Help &amp; training · راهنما · الدليل</title>
<style>
:root{color-scheme:light dark;--bg:#edf3fa;--fg:#102543;--accent:#00766b;--panel:#fff;--line:#c8d6e5;--sub:#3a5270;--warn:#914505}
@media(prefers-color-scheme:dark){:root{--bg:#05070b;--fg:#eff5ff;--accent:#44e4ca;--panel:#0b101bee;--line:#243248;--sub:#bbcee9;--warn:#ffcc79}}
*{box-sizing:border-box}body{margin:auto;max-width:1180px;padding:1.2rem;background:var(--bg);color:var(--fg);font:17px/1.82 "Segoe UI",Tahoma,sans-serif}
@media(prefers-color-scheme:dark){html{background:linear-gradient(90deg,#97b5ff0b 1px,transparent 1px) 0 0/64px 64px,linear-gradient(#97b5ff0b 1px,transparent 1px) 0 0/64px 64px,radial-gradient(ellipse 52% 56% at 50% 0%,#142b5f,transparent),#05070b;background-attachment:fixed}body{background:transparent}}
header,header nav,.toolbar{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:.45rem}
header{border-bottom:1px solid var(--line);padding-block:1rem}strong{font-size:1.55rem;letter-spacing:-.7px}
a,button,input{color:inherit;font:inherit;border:1px solid var(--line);border-radius:11px;padding:.26rem .83rem;background:var(--panel);text-decoration:none}
button{cursor:pointer}a:hover,button:hover,a[aria-current]{color:var(--accent);border-color:var(--accent)}
input{min-width:0;flex:1}main{display:grid;grid-template-columns:18rem minmax(0,1fr);gap:1.4rem;margin-top:1.5rem}
aside{position:sticky;top:.7rem;max-height:95vh;overflow:auto;align-self:start;padding:0 .55rem 1rem}
aside a{display:block;border:0;background:transparent;color:var(--sub);padding:.43rem .63rem;font-size:.95rem}
aside a:hover{background:var(--panel)}small,h2{color:var(--accent)}
article{border-radius:19px;border:1px solid var(--line);background:var(--panel);padding:clamp(1rem,3vw,2rem);margin-bottom:1.2rem;scroll-margin:1rem}
article:target{border-color:var(--accent)}article>a{font-size:.86rem;color:var(--sub)}
h1,h2,h3,p{margin:0 0 .45rem}h2{font-size:1.5rem}h3{margin-top:1rem;font-size:1rem}
article p:last-of-type{border-inline-start:3px solid var(--warn);padding-inline-start:1rem;margin-bottom:1rem}
article h3:last-of-type{color:var(--warn)}.toolbar{margin-bottom:1rem}
@media(max-width:800px){main{grid-template-columns:auto}aside{position:static;max-height:14rem}h1{font-size:1.5rem}body{padding:.75rem}}
@media print{body{background:white;color:black;--accent:#005a60;--warn:#672500;--panel:white}main{display:block}header nav,aside,.toolbar,article>a{display:none}article{break-inside:avoid;border:0;padding:0}}
[hidden]{display:none}
</style></head>
<body><header id="top" dir="ltr"><strong>NETRA</strong>
<nav><a href="#en" lang="en">English</a><a href="#fa" lang="fa">فارسی</a><a href="#ar" lang="ar">العربية</a></nav></header>"""]
for code, (title, placeholder, action, example, note, empty, print_text, top) in labels.items():
    direction = "ltr" if code == "en" else "rtl"
    links, lessons = [], []
    for key, locale, *fields in rows:
        if locale != code:
            continue
        name, lead, steps, sample, warning = map(escape, fields)
        heading, scenario = {
            "en": ("Start with the destination", "A quiet connection after installation"),
            "fa": ("بررسی را از مقصد شروع کنید", "ارتباط کم‌حجم پس از نصب"),
            "ar": ("ابدأ بالوجهة", "اتصال صغير بعد التثبيت")
        }[code] if key=="welcome" else (action, example)
        index = f"{len(links)+1:02}"
        links.append(f'<a href="#{code}-{key}"><small>{index}</small> · {name}</a>')
        lessons.append(f"""<article id="{code}-{key}"><h2>{index} · {name}</h2><p>{lead}</p>
<h3>{heading}</h3><p>{steps}</p><h3>{scenario}</h3><p>{sample}</p>
<h3>{note}</h3><p>{warning}</p><a href="#{code}">↑ {top}</a></article>""")
    page.append(f"""<section lang="{code}" dir="{direction}" id="{code}">
<main><aside><h1>{title}</h1>{''.join(links)}</aside>
<div><div class="toolbar"><input type="search" aria-label="{placeholder}" placeholder="{placeholder}">
<button type="button" onclick="window.print()">{print_text}</button></div>
<p role="status" hidden>{empty}</p>{''.join(lessons)}</div></main></section>""")
page.append("""<script>
const parts = [...document.querySelectorAll('section')];
function filter(section){
  const words = section.querySelector('input').value.trim().toLowerCase().split(/\\s+/);
  const links = section.querySelectorAll('aside a');
  let hits = 0;
  section.querySelectorAll('article').forEach((a,i)=>{
    const text = a.textContent.toLowerCase();
    const found = words.every(word=>text.includes(word));
    a.hidden = links[i].hidden = !found;
    if (found) hits++;
  });
  section.querySelector('[role=status]').hidden = hits > 0;
}
function route(){
  const target = location.hash.slice(1);
  const selected = parts.find(p=>p.id === target.split('-')[0]) || parts[0];
  parts.forEach(p=>p.hidden = p !== selected);
  document.documentElement.lang = selected.id;
  document.querySelectorAll('header a').forEach(a=>{
    if(a.lang === selected.id) a.setAttribute('aria-current','page');
    else a.removeAttribute('aria-current');
  });
  const lesson = document.getElementById(target);
  if(lesson && lesson.matches('article') && selected.contains(lesson)){
    if(lesson.hidden){selected.querySelector('input').value = '';filter(selected)}
    lesson.scrollIntoView();
  } else window.scrollTo(0,0);
}
parts.forEach(p=>p.querySelector('input').addEventListener('input',()=>filter(p)));
window.addEventListener('hashchange', route);
route();
</script></body></html>""")
fonts = []
for weight, name in [(400, "Regular"), (700, "Bold")]:
    path = root / f"src/NetWatch/Resources/Vazirmatn-{name}.ttf"
    encoded = b64encode(path.read_bytes()).decode("ascii")
    fonts.append(f'@font-face{{font-family:Vazirmatn;font-weight:{weight};src:url(data:font/ttf;base64,{encoded}) format("truetype")}}')
fonts.append('html:lang(fa) body,html:lang(ar) body,[lang=fa],[lang=ar]{font-family:Vazirmatn,Tahoma,sans-serif}')
license_text = (root / "docs/licenses/Vazirmatn-OFL.txt").read_text(encoding="utf-8")
html = "\n".join(page).replace("</style>", "\n".join(fonts)+"</style>")
(root / "docs/guide.html").write_text(html+"\n<!-- "+license_text.replace("--","—")+" -->\n", encoding="utf-8")
