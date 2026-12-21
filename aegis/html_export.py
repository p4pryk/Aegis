"""Self-contained HTML rendering of console frames: no scripts, no network requests."""
import datetime, html

from tui import BACKGROUNDS, THEMES, rich

FALLBACK = {'bold': ('heading', 'title', 'strong', 'key'), 'dim': ('dim', 'border', 'track', 'muted', 'keytext', 'tab')}


def css(theme):
    table = THEMES.get(theme); rules = []
    if table is None:
        rules.append('.s-neutral{color:#e5e5e5}')
        for name in THEMES['aegis']:
            bold = name in FALLBACK['bold'] or name.endswith('-b') or name[0] == 'g' and name[1:].isdigit()
            inverse = name.startswith('pill-') and name != 'pill-neutral' or name in ('tab-active', 'match')
            rules.append(f".s-{name}{{color:{'#111' if inverse else '#8a8a8a' if name in FALLBACK['dim'] else '#e5e5e5'};{'background:#e5e5e5;' if inverse else ''}{'font-weight:700;' if bold or inverse else ''}}}")
        return '\n'.join(rules)
    for name, (fg, bg, attrs) in table.items():
        rules.append(f".s-{name}{{color:{fg};{'background:'+bg+';' if bg else ''}{'font-weight:700;' if 'b' in attrs else ''}}}")
    return '\n'.join(rules)


def frame_html(lines):
    rows = []
    for line in lines:
        rows.append(''.join(f'<span class="s-{style}">{html.escape(text)}</span>' for text, style in rich(line)))
    return '\n'.join(rows)


def document(frames, theme='aegis', demo=False, now=None):
    """``frames`` is [(key, label, rows)]; every frame becomes one terminal window."""
    background = BACKGROUNDS.get(theme, '#0b1220')
    when = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC') if now else ''
    note = 'Synthetic demo dataset — not a recording of a host.' if demo else 'Recorded console frames — not a live host-state check.'
    windows = ''.join(
        f'<section class="window" id="{html.escape(key)}"><header><i></i><i></i><i></i><b>aegis — {html.escape(label.lower())}</b></header>'
        f'<pre>{frame_html(lines)}</pre></section>' for key, label, lines in frames)
    links = ''.join(f'<a href="#{html.escape(key)}">{html.escape(label)}</a>' for key, label, _ in frames)
    return f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS console export</title>
<style>
html{{background:#05080f;color:#94a3b8;font:14px/1.5 system-ui,sans-serif}}
body{{margin:0;padding:28px 24px 64px;display:flex;flex-direction:column;align-items:center;gap:28px}}
nav{{display:flex;flex-wrap:wrap;gap:6px;justify-content:center}}
nav a{{color:#94a3b8;text-decoration:none;padding:4px 10px;border:1px solid #1e293b;border-radius:999px}}
nav a:hover{{color:#e2e8f0;border-color:#475569}}
p{{margin:0;font-size:12px}}
.window{{background:{background};border:1px solid #1e293b;border-radius:12px;box-shadow:0 24px 60px -20px #000c,0 0 0 1px #ffffff08 inset;overflow:hidden;max-width:100%}}
.window header{{display:flex;align-items:center;gap:7px;padding:10px 14px;background:#ffffff08;border-bottom:1px solid #ffffff10}}
.window header i{{width:11px;height:11px;border-radius:50%;background:#f87171}}
.window header i:nth-child(2){{background:#fbbf24}}
.window header i:nth-child(3){{background:#4ade80}}
.window header b{{flex:1;text-align:center;font:500 12px system-ui,sans-serif;color:#64748b;margin-right:47px}}
pre{{margin:0;padding:14px 18px 16px;overflow-x:auto;font:15px/20px "JetBrains Mono","Cascadia Mono","DejaVu Sans Mono",Menlo,Consolas,monospace;font-variant-ligatures:none}}
{css(theme)}
</style></head><body>
<nav>{links}</nav>
<p>{html.escape(note)} {html.escape(when)}</p>
{windows}
</body></html>
'''
