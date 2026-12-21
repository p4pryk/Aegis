"""Terminal drawing primitives for the read-only console.

Everything here is presentation: text lines carry named styles and are turned
into escape sequences only when painted. Standard library only.
"""
import datetime, json, os, re, textwrap, unicodedata


class Line(str):
    """A display row. ``segments`` is an optional list of (text, style) pairs."""
    def __new__(cls, text, level='neutral', segments=None):
        obj = super().__new__(cls, text); obj.level = level; obj.segments = segments; return obj


ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
LEVELS = ('neutral', 'healthy', 'warning', 'critical', 'defended')
GLYPHS = {'neutral': '●', 'healthy': '●', 'warning': '▲', 'critical': '✖', 'defended': '◆'}
MARKERS = {'neutral': '[i]', 'warning': '[!]', 'critical': '[x]', 'defended': '[<>]'}
NBSP = '\xa0'


def safe(value):
    value = ANSI.sub('', str(value))
    return ''.join(c if c == '\n' or not unicodedata.category(c).startswith('C') else ' ' for c in value)


def cells(value):
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in ('W', 'F') else 1 for c in value)


def fit(value, width):
    value = safe(value).replace('\n', ' '); out = ''; used = 0
    for c in value:
        n = cells(c)
        if used+n > width: break
        out += c; used += n
    return out+' '*(width-used)


def stamp(value):
    try: return datetime.datetime.fromtimestamp(float(value)).strftime('%H:%M:%S')
    except (ValueError, TypeError, OverflowError, OSError): return '--:--:--'


def decoded(value, default):
    try: return json.loads(value) if isinstance(value, str) else value
    except (ValueError, TypeError): return default


def number(value):
    try: return f'{int(value):,}'
    except (ValueError, TypeError, OverflowError): return '--'


def wrapped(value, width, level='neutral'):
    # Break long subjects and model text; fit() additionally bounds display cells.
    return [Line(fit(line, width), level) for line in textwrap.wrap(safe(value).replace('\n', ' '), width=max(1, width), break_long_words=True, break_on_hyphens=False)] or [Line(fit('', width), level)]


# ── segments ────────────────────────────────────────────────────────────────

def parts_of(line):
    """Normalized (text, style) pairs for any row."""
    return list(getattr(line, 'segments', None) or [(str(line), getattr(line, 'level', 'neutral'))])


def seg(parts, width=None, level='neutral'):
    """Build a row from (text, style) pairs, clipped and padded to ``width`` cells."""
    out = []; used = 0
    for text, style in parts:
        text = safe(text).replace('\n', ' ').replace(NBSP, ' ')
        if width is not None:
            kept = ''
            for c in text:
                n = cells(c)
                if used+n > width: break
                kept += c; used += n
            text = kept
        if text and out and out[-1][1] == style: out[-1] = (out[-1][0]+text, style)
        elif text: out.append((text, style))
    if width is not None and used < width: out.append((' '*(width-used), 'neutral'))
    return Line(''.join(t for t, _ in out), level, out)


def clip(line, width):
    return seg(rich(line), width, getattr(line, 'level', 'neutral'))


def wrap_parts(parts, width, indent=0, level='neutral', first=None, rest=None):
    """Word-wrap styled text. ``first``/``rest`` are styled prefixes for the first and following rows."""
    first = first or []; rest = rest if rest is not None else ([(' '*indent, 'neutral')] if indent else [])
    room_first = max(1, width-sum(cells(t) for t, _ in first)); room_rest = max(1, width-sum(cells(t) for t, _ in rest))
    words = []; word = []
    for text, style in parts:
        for c in safe(text).replace('\n', ' '):
            if c == ' ':
                if word: words.append(word); word = []
            else: word.append((c, style))
    if word: words.append(word)
    rows = [[]]; used = 0
    for word in words:
        room = room_first if len(rows) == 1 else room_rest
        size = sum(cells(c) for c, _ in word)
        if used and used+1+size > room:
            rows.append([]); used = 0; room = room_rest
        if used: rows[-1].append((' ', word[0][1] if rows[-1] and rows[-1][-1][1] == word[0][1] else 'neutral')); used += 1
        for c, style in word:
            n = cells(c)
            if used+n > room:
                rows.append([]); used = 0; room = room_rest
            rows[-1].append((c, style)); used += n
    lines = []
    for n, row in enumerate(rows):
        merged = list(first if n == 0 else rest)
        for c, style in row:
            if merged and merged[-1][1] == style: merged[-1] = (merged[-1][0]+c, style)
            else: merged.append((c, style))
        lines.append(seg(merged, width, level))
    return lines


def pill(text, level='neutral'):
    return (NBSP+str(text).replace(' ', NBSP)+NBSP, 'pill-'+level)


# ── semantic highlighting of plain rows ─────────────────────────────────────

PILL_LEVELS = {
    'critical': ('ERROR', 'DOWN', 'STALE', 'MISSING', 'ALERT', 'REVIEW REQUIRED', 'POLICY VIOLATION', 'FAILED', 'UNVERIFIED', 'REFUSED', 'UNSAFE'),
    'warning': ('GAP', 'LAGGING', 'UNKNOWN', 'SUSPICIOUS', 'CONTEXT ONLY', 'PARTIAL', 'NEEDS CONFIG', 'FORMAT REVIEW', 'PENDING', 'EXPIRED', 'HISTORICAL'),
    'healthy': ('LIVE', 'QUIET', 'READY', 'OBSERVED', 'VERIFIED LINK', 'ONLINE'),
    'defended': ('DEFENSE VERIFIED', 'RESTORED', 'CONTAINED', 'VERIFIED', 'DEFENDED', 'EXECUTED'),
}
SYMBOLS = {'[i]': ('●  ', 'dim'), '[!]': ('▲  ', 'warning'), '[x]': ('✖  ', 'critical'), '[<>]': ('◆   ', 'defended'),
           '[OK]': ('●   ', 'healthy'), '[--]': ('○   ', 'dim'), '[!!]': ('▲   ', 'critical')}
TOKEN = re.compile(r'(?P<cursor>^▶ )|(?P<symbol>\[(?:i|!|x|<>|OK|--|!!)\])|(?P<pill>\[[A-Z][A-Z0-9 /_+-]*\])|(?P<tag>\[[a-z][\w .:/-]*\])'
                   r'|(?P<time>\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d[\d.:+Z-]*|\b\d\d:\d\d:\d\d\b)|(?P<ref>#\d+\b)|(?P<kv>\b[a-z_]+=)'
                   r'|(?P<sep> [|/·] )|(?P<hex>\b[0-9a-f]{16,}\b)')
HEADING = re.compile(r'^[A-Z][A-Z]+(?: [A-Z+&]+)*(?= [/—-] |\s*$)')


def pill_level(label, default='neutral'):
    for level, words in PILL_LEVELS.items():
        if any(word in label for word in words): return level
    return default if default != 'neutral' else 'neutral'


def highlight(text, level='neutral'):
    """Split a plain row into styled segments without changing its cell width."""
    text = str(text); out = []; position = 0; base = level
    for match in TOKEN.finditer(text):
        if match.start() > position: out.append((text[position:match.start()], base))
        token = match.group(); kind = match.lastgroup
        if kind == 'cursor': out.append((token, 'accent-b'))
        elif kind == 'symbol': out.append((SYMBOLS[token][0], level if level != 'neutral' and token in ('[!]', '[i]') else SYMBOLS[token][1]))
        elif kind == 'pill': out.append((' '+token[1:-1]+' ', 'pill-'+pill_level(token[1:-1], level)))
        elif kind == 'tag': out.append((token, 'accent2'))
        elif kind == 'time': out.append((token, 'dim'))
        elif kind == 'ref': out.append((token, 'accent'))
        elif kind == 'kv': out.append((token, 'dim' if level == 'neutral' else base))
        elif kind == 'sep': out.append((token, 'dim'))
        else: out.append((token, 'muted' if level == 'neutral' else base))
        position = match.end()
    if position < len(text): out.append((text[position:], base))
    return out or [(text, base)]


def rich(line):
    """Segments for a row: explicit ones win, plain rows are highlighted."""
    explicit = getattr(line, 'segments', None)
    if explicit: return list(explicit)
    text = str(line); level = getattr(line, 'level', 'neutral'); bare = text.strip()
    if bare and set(bare) <= set('-') and len(bare) >= 8: return [('─'*len(text), 'border')]
    if bare and set(bare) <= set('=') and len(bare) >= 8: return [('━'*len(text), 'border')]
    if level == 'neutral':
        heading = HEADING.match(text)
        if heading and len(heading.group()) >= 6:
            return [('▍', 'accent'), (heading.group(), 'heading')]+highlight(text[heading.end():], 'muted') if len(text) > len(heading.group()) else [('▍', 'accent'), (heading.group(), 'heading')]
    return highlight(text, level)


def mark(line, query):
    """Re-style every case-insensitive occurrence of ``query`` without changing the text."""
    if not query: return line
    needle = query.lower(); out = []; hit = False
    for text, style in rich(line):
        low = text.lower(); position = 0
        while True:
            found = low.find(needle, position)
            if found < 0: break
            if found > position: out.append((text[position:found], style))
            out.append((text[found:found+len(needle)], 'match')); position = found+len(needle); hit = True
        if position < len(text): out.append((text[position:], style))
    return Line(str(line), getattr(line, 'level', 'neutral'), out) if hit else line


def decorate(lines, width):
    """Give rows produced by the text-only view modules their final styling."""
    out = []
    for line in lines:
        parts = rich(line)
        # A heading gains one cell for its marker; clip keeps the row inside its width.
        out.append(seg(parts, width, getattr(line, 'level', 'neutral')))
    return out


# ── widgets ─────────────────────────────────────────────────────────────────

BLOCKS = ' ▁▂▃▄▅▆▇█'
EIGHTHS = ' ▏▎▍▌▋▊▉█'


def sparkline(values, width):
    values = [max(0, v) for v in values][-width:] if width > 0 else []
    top = max(values, default=0)
    text = ''.join(BLOCKS[0 if not v else max(1, min(8, round(v/top*8)))] if top else BLOCKS[0] for v in values)
    return ' '*(width-len(text))+text


def resample(values, width):
    """Aggregate a series into ``width`` buckets (sum)."""
    if width <= 0 or not values: return [0]*max(0, width)
    out = [0]*width
    for n, value in enumerate(values): out[min(width-1, n*width//len(values))] += value
    return out


def bar(fraction, width, fill='accent', empty='track'):
    """Horizontal gauge with eighth-cell precision."""
    width = max(0, width); fraction = min(1, max(0, fraction)); eighths = round(fraction*width*8)
    full, part = divmod(eighths, 8)
    parts = [('█'*full, fill)] if full else []
    if part and full < width: parts.append((EIGHTHS[part], fill)); full += 1
    if full < width: parts.append(('░'*(width-full), empty))
    return parts


def stacked(shares, width):
    """Proportional stacked bar from [(value, style)]; every non-zero share gets at least one cell."""
    total = sum(v for v, _ in shares if v > 0)
    if not total or width <= 0: return [('░'*max(0, width), 'track')]
    live = [(v, s) for v, s in shares if v > 0]
    sizes = [max(1, int(v/total*width)) for v, _ in live]
    while sum(sizes) > width and max(sizes) > 1: sizes[sizes.index(max(sizes))] -= 1
    n = 0
    while sum(sizes) < width: sizes[n % len(sizes)] += 1; n += 1
    return [('█'*size, style) for size, (_, style) in zip(sizes, live)][:width]


def rule(width, title='', style='border'):
    if not title: return seg([('─'*width, style)], width)
    return seg([('── ', style), (title, 'heading'), (' ', 'neutral'), ('─'*width, style)], width)


def panel(title, body, width, height=None, hint='', scroll=None, style='border', level=None, title_style='title'):
    """Rounded frame around ``body`` rows. ``scroll`` is (offset, total) and draws a thumb on the right edge."""
    width = max(4, width); inner = width-4
    rows = list(body)
    if height is not None:
        visible = max(0, height-2); rows = (rows+[Line('')]*visible)[:visible]
    edge = level or style
    title_parts = [('╭─', edge)]
    if title: title_parts += [(' '+title+' ', title_style)]
    used = sum(cells(t) for t, _ in title_parts)
    top = seg(title_parts+[('─'*max(0, width-used-1), edge), ('╮', edge)], width) if width-used-1 >= 0 else seg(title_parts, width)
    thumb = set()
    if scroll and rows:
        offset, total = scroll
        if total > len(rows):
            size = max(1, len(rows)*len(rows)//total); start = min(len(rows)-size, round(offset/max(1, total-len(rows))*(len(rows)-size)))
            thumb = set(range(start, start+size))
    out = [top]
    for n, row in enumerate(rows):
        content = clip(row, inner)
        out.append(Line('│ '+str(content)+' │', getattr(row, 'level', 'neutral'),
                        [('│', edge), (' ', 'neutral')]+parts_of(content)+[(' ', 'neutral'), ('┃' if n in thumb else '│', 'accent' if n in thumb else edge)]))
    hint = ' '+hint+' ' if hint else ''
    fill = max(0, width-2-cells(hint)-1)
    out.append(seg([('╰', edge), ('─'*fill, edge), (hint, 'dim'), ('─', edge), ('╯', edge)], width) if hint and width >= cells(hint)+4 else seg([('╰'+'─'*(width-2)+'╯', edge)], width))
    return out


def hstack(blocks, gap=1):
    """Place equally tall or ragged blocks of rows side by side."""
    height = max((len(b) for b in blocks), default=0); out = []
    widths = [max((cells(str(r)) for r in b), default=0) for b in blocks]
    for n in range(height):
        parts = []
        for index, block in enumerate(blocks):
            if index: parts.append((' '*gap, 'neutral'))
            parts += parts_of(clip(block[n], widths[index])) if n < len(block) else [(' '*widths[index], 'neutral')]
        out.append(seg(parts))
    return out


# ── themes and painting ─────────────────────────────────────────────────────

def _theme(text, dim, muted, border, accent, accent2, gradient, healthy='#4ade80', warning='#fbbf24', critical='#f87171', defended='#60a5fa', ink='#0b1220', track='#263244', chip='#1e293b'):
    styles = {
        'neutral': (text, None, ''), 'dim': (dim, None, ''), 'muted': (muted, None, ''), 'border': (border, None, ''), 'track': (track, None, ''),
        'accent': (accent, None, ''), 'accent2': (accent2, None, ''), 'heading': (accent, None, 'b'), 'title': (text, None, 'b'), 'strong': (text, None, 'b'),
        'healthy': (healthy, None, ''), 'warning': (warning, None, ''), 'critical': (critical, None, ''), 'defended': (defended, None, ''),
        'healthy-b': (healthy, None, 'b'), 'warning-b': (warning, None, 'b'), 'critical-b': (critical, None, 'b'), 'defended-b': (defended, None, 'b'), 'accent-b': (accent, None, 'b'),
        'pill-neutral': (text, chip, ''), 'pill-healthy': (ink, healthy, 'b'), 'pill-warning': (ink, warning, 'b'), 'pill-critical': (ink, critical, 'b'), 'pill-defended': (ink, defended, 'b'),
        'pill-accent': (ink, accent, 'b'), 'match': (ink, warning, 'b'), 'tab': (muted, None, ''), 'tab-active': (ink, accent, 'b'), 'key': (accent, chip, 'b'), 'keytext': (muted, None, ''),
    }
    for n, color in enumerate(gradient): styles['g'+str(n)] = (color, None, 'b')
    return styles


def blend(a, b, steps):
    a = [int(a[i:i+2], 16) for i in (1, 3, 5)]; b = [int(b[i:i+2], 16) for i in (1, 3, 5)]
    return ['#'+''.join(f'{round(x+(y-x)*n/max(1, steps-1)):02x}' for x, y in zip(a, b)) for n in range(steps)]


GRADIENT_STEPS = 12
THEMES = {
    'aegis': _theme('#dbe4f0', '#5f6f86', '#94a3b8', '#3a4a63', '#5eead4', '#a5b4fc', blend('#5eead4', '#818cf8', GRADIENT_STEPS)),
    'ember': _theme('#f1e7dc', '#7d6a5b', '#b9a595', '#5a4636', '#fb923c', '#fcd34d', blend('#fcd34d', '#f43f5e', GRADIENT_STEPS), defended='#7dd3fc', track='#3a2c22', chip='#33261d', ink='#1a0f08'),
    'matrix': _theme('#c9f7d5', '#4f7a5c', '#86b897', '#2f5a3d', '#4ade80', '#a3e635', blend('#a3e635', '#22c55e', GRADIENT_STEPS), healthy='#86efac', defended='#67e8f9', track='#1d3526', chip='#173022', ink='#041208'),
    'mono': None,
}
THEME_NAMES = list(THEMES)
BACKGROUNDS = {'aegis': '#0b1220', 'ember': '#16100c', 'matrix': '#050f09', 'mono': '#111111'}
ASCII_MAP = str.maketrans({'╭': '+', '╮': '+', '╰': '+', '╯': '+', '─': '-', '━': '=', '│': '|', '┃': '#', '●': '*', '○': 'o', '▲': '!', '✖': 'x', '◆': '+',
                           '▍': '|', '▌': '|', '▏': '|', '▎': '|', '▋': '#', '▊': '#', '▉': '#', '█': '#', '░': '.', '▁': '_', '▂': '_', '▃': '.', '▄': ':', '▅': ':', '▆': '|', '▇': '|',
                           '▀': '"', '▸': '>', '▶': '>', '★': '*', '·': '.', '…': '~', '◢': '/', '◣': '\\', '◥': '\\', '◤': '/', '›': '>', '⇥': '>', '↵': '>', '▟': '/', '▙': '\\', '▜': '\\', '▛': '/', '—': '-', '–': '-', '≥': '>', '→': '>', '↑': '^', '↓': 'v', '┄': '-', '╌': '-', '├': '|', '└': '`', '┬': '+'})


def color_depth(stream=None, environ=None):
    environ = os.environ if environ is None else environ
    if environ.get('NO_COLOR'): return 'none'
    if environ.get('COLORTERM', '').lower() in ('truecolor', '24bit'): return 'truecolor'
    return '256'


def _rgb(color): return tuple(int(color[i:i+2], 16) for i in (1, 3, 5))


def _cube(color):
    r, g, b = _rgb(color)
    if max(r, g, b)-min(r, g, b) < 12: return 232+min(23, max(0, round((r-8)/10)))
    return 16+36*round(r/255*5)+6*round(g/255*5)+round(b/255*5)


def sgr(style, theme='aegis', depth='truecolor'):
    """Escape sequence for a named style."""
    table = THEMES.get(theme) or None
    if depth == 'none' or table is None:
        codes = ['7'] if style.startswith('pill-') and style != 'pill-neutral' or style in ('tab-active', 'match') else ['1'] if style in ('heading', 'title', 'strong', 'key') or style.endswith('-b') or style.startswith('g') and style[1:].isdigit() else ['2'] if style in ('dim', 'border', 'track') else []
        return '\x1b[0m'+('\x1b['+';'.join(codes)+'m' if codes else '')
    fg, bg, attrs = table.get(style, table['neutral']); codes = ['0']
    if 'b' in attrs: codes.append('1')
    for color, base in ((fg, 38), (bg, 48)):
        if color: codes.append(f'{base};2;{_rgb(color)[0]};{_rgb(color)[1]};{_rgb(color)[2]}' if depth == 'truecolor' else f'{base};5;{_cube(color)}')
    return '\x1b['+';'.join(codes)+'m'


def paint(line, theme='aegis', depth='truecolor', ascii_only=False):
    out = ''
    for text, style in rich(line):
        out += sgr(style, theme, depth)+(text.translate(ASCII_MAP) if ascii_only else text)
    return out+'\x1b[0m'


def plain(line, ascii_only=False):
    text = ''.join(t for t, _ in rich(line))
    return text.translate(ASCII_MAP) if ascii_only else text
