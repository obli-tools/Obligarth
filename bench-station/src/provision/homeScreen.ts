import { DeviceGoneError, type AdbResult } from '../adb/runner';

/**
 * 1.0.20, owner requests of 20/12/2026: the Home screen of a Samsung phone (One UI Home) set at the bench, then the
 * notifications of the preparation cleared.
 *
 * One UI places what a button adds (the pin dialog of a shortcut, « Ajouter » of the widget picker) from the SECOND page
 * on, even when the first one has room: only a drag lands on the first page (the default one). So:
 *  - the apps asked (the required apps declaring `<package>.action.PIN_SHORTCUT`, and the Clock) are dragged from the
 *    Apps screen: a long press there brings the Home screen up on its default page, the icon is dropped on a free cell of
 *    it (the last row first), the page read in the middle of the drag (`uiautomator dump`);
 *  - their copies on the other pages are removed (long press, « Supprimer »), then a page left empty;
 *  - the clock widget « Horloge numérique » 4x2 is dragged from the widget picker (searched by its name) onto the first
 *    free 4x2 block of the default page (the top). Its previews tick every second: nothing can be read once they show
 *    (`uiautomator` never gets an idle state), so the preview is reached by its offset from the result found, and the
 *    widget comes last;
 *  - the notification shade is opened and « Effacer » pressed (the ongoing ones, such as the agent's, stay).
 * Best effort, all of it: what could not be done is written in the raw log, never a reservation nor a failure. Only with
 * the Samsung launcher, the keyguard not shown; the widget is searched by its French name.
 */

export const SAMSUNG_LAUNCHER = 'com.sec.android.app.launcher';
export const CLOCK_LABELS = ['Horloge', 'Clock'];
const UI_FILE = '/data/local/tmp/obligarth-ui.xml';
/** Measured on One UI 7 (Galaxy A17, 1080x2340, 450 dpi): the 4x2 preview of « Horloge numérique » is centred 519 dp
 *  below the bottom of the result's label, once the result is opened. */
const WIDGET_4X2_BELOW_DP = 519;
const WIDGET_SEARCH = 'Horloge%snum';
/** A failed reading of the screen tried again, at most DUMP_TRIES times DUMP_GAP_MS apart. */
const DUMP_TRIES = 3;
const DUMP_GAP_MS = 2000;
const REMOVE_RE = /^(Supprimer|Remove)\b/;

export interface UiNode { text: string; id: string; cls: string; desc: string; x1: number; y1: number; x2: number; y2: number }

const cx = (n: UiNode): number => Math.round((n.x1 + n.x2) / 2);
const cy = (n: UiNode): number => Math.round((n.y1 + n.y2) / 2);

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
function decode(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === '#') {
      const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(n) && n > 0 && n < 0x110000 ? String.fromCodePoint(n) : m;
    }
    return ENTITIES[e.toLowerCase()] ?? m;
  });
}

/** The nodes of a `uiautomator dump` (only those with bounds). */
export function parseUi(xml: string): UiNode[] {
  const out: UiNode[] = [];
  for (const m of xml.matchAll(/<node\b([^>]*?)\/?>/g)) {
    const attrs = m[1];
    const get = (k: string): string => {
      const r = new RegExp(`(?:^|\\s)${k}="([^"]*)"`).exec(attrs);
      return r ? decode(r[1]) : '';
    };
    const b = /^\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]$/.exec(get('bounds'));
    if (!b) continue;
    out.push({ text: get('text'), id: get('resource-id'), cls: get('class'), desc: get('content-desc'), x1: +b[1], y1: +b[2], x2: +b[3], y2: +b[4] });
  }
  // An icon without a description takes the text of its label (the TextView :id/icon inside it).
  for (const n of out) {
    if (n.desc || !/:id\/(icon_container|folder_icon_container)$/.test(n.id)) continue;
    const t = out.find((m) => m.id.endsWith(':id/icon') && m.text && cx(m) > n.x1 && cx(m) < n.x2 && cy(m) > n.y1 && cy(m) < n.y2);
    if (t) n.desc = t.text;
  }
  return out;
}


export interface Grid { x: number; y: number; w: number; h: number; cols: number; rows: number; used: boolean[][] }

/** The cell layout of the page on screen (the widest: the neighbours only peek at the edges), its grid from the size of
 *  one icon (one icon = one cell; 4x6 when the page has none), the cells its icons, folders and widgets hold. */
export function gridOf(nodes: UiNode[]): Grid | null {
  const layouts = nodes.filter((n) => n.id.endsWith(':id/wsCellLayout') && n.x2 > n.x1 && n.y2 > n.y1);
  if (!layouts.length) return null;
  const L = layouts.reduce((a, b) => (b.x2 - b.x1 > a.x2 - a.x1 ? b : a));
  const inside = (n: UiNode): boolean => cx(n) > L.x1 && cx(n) < L.x2 && cy(n) > L.y1 && cy(n) < L.y2;
  const icons = nodes.filter((n) => /:id\/(icon_container|folder_icon_container)$/.test(n.id) && inside(n));
  const widgets = nodes.filter((n) => n.cls === 'android.appwidget.AppWidgetHostView' && inside(n));
  const W = L.x2 - L.x1;
  const H = L.y2 - L.y1;
  const ref = icons.find((n) => n.x2 > n.x1 && n.y2 > n.y1);
  const cols = ref ? Math.min(8, Math.max(1, Math.round(W / (ref.x2 - ref.x1)))) : 4;
  const rows = ref ? Math.min(10, Math.max(1, Math.round(H / (ref.y2 - ref.y1)))) : 6;
  const w = W / cols;
  const h = H / rows;
  const used = Array.from({ length: rows }, () => Array<boolean>(cols).fill(false));
  for (const n of [...icons, ...widgets]) {
    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        const px = L.x1 + (c + 0.5) * w;
        const py = L.y1 + (r + 0.5) * h;
        if (px > n.x1 && px < n.x2 && py > n.y1 && py < n.y2) used[r][c] = true;
      }
    }
  }
  return { x: L.x1, y: L.y1, w, h, cols, rows, used };
}

/** What the page on screen holds (its icons, folders and widgets, with their places): two readings of the same page
 *  give the same signature. */
export function pageSignature(nodes: UiNode[]): string {
  const layouts = nodes.filter((n) => n.id.endsWith(':id/wsCellLayout') && n.x2 > n.x1);
  if (!layouts.length) return '';
  const L = layouts.reduce((a, b) => (b.x2 - b.x1 > a.x2 - a.x1 ? b : a));
  return nodes.filter((n) => (/:id\/(icon_container|folder_icon_container)$/.test(n.id) || n.cls === 'android.appwidget.AppWidgetHostView')
    && cx(n) > L.x1 && cx(n) < L.x2 && cy(n) > L.y1 && cy(n) < L.y2).map((n) => `${n.desc}@${n.x1},${n.y1}`).sort().join('|');
}

/** A free cell for an icon: the last row first, left to right, then the rows above. Its centre. */
export function freeCell(g: Grid): [number, number] | null {
  for (let r = g.rows - 1; r >= 0; r--) {
    for (let c = 0; c < g.cols; c++) if (!g.used[r][c]) return [Math.round(g.x + (c + 0.5) * g.w), Math.round(g.y + (r + 0.5) * g.h)];
  }
  return null;
}

/** The first free block of sx x sy cells from the top, left to right: its centre and its top-left cell's centre. */
export function freeBlock(g: Grid, sx: number, sy: number): { centre: [number, number]; first: [number, number] } | null {
  for (let r = 0; r + sy <= g.rows; r++) {
    for (let c = 0; c + sx <= g.cols; c++) {
      let free = true;
      for (let i = 0; i < sy && free; i++) for (let j = 0; j < sx && free; j++) if (g.used[r + i][c + j]) free = false;
      if (free) {
        return {
          centre: [Math.round(g.x + (c + sx / 2) * g.w), Math.round(g.y + (r + sy / 2) * g.h)],
          first: [Math.round(g.x + (c + 0.5) * g.w), Math.round(g.y + (r + 0.5) * g.h)],
        };
      }
    }
  }
  return null;
}

/** A digital clock widget of the Clock PLACED (the section « Widgets: » of `dumpsys appwidget`); the section « Providers: »
 *  lists every widget the apps offer, placed or not (1.0.21 read it: the widget was never added). */
export function clockWidgetPlaced(dumpsys: string): boolean {
  const start = dumpsys.search(/^Widgets:/m);
  if (start < 0) return false;
  const rest = dumpsys.slice(start + 8);
  const end = rest.search(/^\S/m);
  const widgets = end >= 0 ? rest.slice(0, end) : rest;
  return /provider=ProviderId\{[^}]*cmp:ComponentInfo\{com\.sec\.android\.app\.clockpackage\/[\w.$]*[Dd]igital[Cc]lock/.test(widgets);
}

const labelOf = (n: UiNode, label: string): boolean => n.desc === label || n.desc.startsWith(`${label},`);

export interface HomeDeps {
  /** `adb shell <argv>` on the card's device, without the raw log (the dumps are long). */
  sh(argv: string[], timeoutMs?: number): Promise<AdbResult>;
  sleep(ms: number): Promise<void>;
  /** One line of the raw log of the card. */
  log(line: string): void;
}

export interface HomeResult { placed: string[]; widget: boolean; notifications: boolean }

export class HomeScreen {
  private W = 1080;
  private H = 2340;
  private dp = 2.8125;

  constructor(private readonly d: HomeDeps) {}

  private run(script: string, timeoutMs = 30_000): Promise<AdbResult> {
    return this.d.sh(['sh', '-c', script], timeoutMs);
  }

  /** The screen read by `uiautomator dump`, tried again while it fails: it never gets an « idle state » while something
   *  moves on the screen (1.0.22, A17 of 20/12/2026: right after the initial setup, the apps being installed or updated
   *  animate their icons). Its last error written in the raw log (once per kind). null after the last try. */
  private async dump(tries = DUMP_TRIES): Promise<UiNode[] | null> {
    for (let i = 0; i < tries; i++) {
      if (i > 0) await this.d.sleep(DUMP_GAP_MS);
      const r = await this.run(`rm -f ${UI_FILE}; uiautomator dump ${UI_FILE} 2>&1 | grep -v 'dumped to' | head -2; echo '--obligarth--'; cat ${UI_FILE} 2>/dev/null; rm -f ${UI_FILE}`, 45_000);
      const cut = r.stdout.indexOf('--obligarth--');
      const xml = cut >= 0 ? r.stdout.slice(cut) : r.stdout;
      if (!r.timedOut && xml.includes('<hierarchy')) {
        const nodes = parseUi(xml);
        if (nodes.length) return nodes;
      }
      const why = (r.timedOut ? 'timeout' : (cut >= 0 ? r.stdout.slice(0, cut) : '').replace(/\s+/g, ' ').trim().slice(0, 120)) || 'no hierarchy';
      if (!this.dumpErrors.has(why)) { this.dumpErrors.add(why); this.d.log(`[home] screen not read (${why})`); }
    }
    return null;
  }
  private readonly dumpErrors = new Set<string>();

  private async tap(n: UiNode): Promise<void> {
    await this.run(`input tap ${cx(n)} ${cy(n)}`);
  }

  private async home(): Promise<void> {
    await this.run('input keyevent KEYCODE_HOME');
    await this.d.sleep(700);
    await this.run('input keyevent KEYCODE_HOME');
    await this.d.sleep(1000);
  }

  /** Everything, in its order. Never throws but for a device gone. */
  async arrange(labels: string[]): Promise<HomeResult> {
    const res: HomeResult = { placed: [], widget: false, notifications: false };
    let prepared = false;
    try {
      prepared = await this.prepare();
      if (prepared) {
        res.placed = await this.placeIcons(labels);
        await this.removeCopies(res.placed);
        res.widget = await this.addClockWidget();
      }
      res.notifications = await this.clearNotifications();
    } catch (err) {
      if (err instanceof DeviceGoneError) throw err;
      this.d.log(`[home] stopped: ${err instanceof Error ? err.message.slice(0, 80) : 'error'}`);
    } finally {
      if (prepared) {
        try { await this.restore(); } catch (err) { if (err instanceof DeviceGoneError) throw err; }
      }
    }
    return res;
  }

  /** The size and density read, the animations off (saved), the screen on, at home; false when the keyguard stays. */
  async prepare(): Promise<boolean> {
    const s = await this.run('wm size; wm density');
    const size = [...s.stdout.matchAll(/size:\s*(\d+)x(\d+)/g)].pop();
    const dens = [...s.stdout.matchAll(/density:\s*(\d+)/g)].pop();
    if (size) { this.W = +size[1]; this.H = +size[2]; }
    if (dens) this.dp = +dens[1] / 160;
    await this.run('input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard');
    await this.d.sleep(800);
    const k = await this.run("dumpsys window | grep -o 'isKeyguardShowing=[a-z]*' | head -1");
    if (/=true/.test(k.stdout)) {
      this.d.log('[home] the screen is locked: the Home screen is left as it is');
      return false;
    }
    // 1.0.26: the animations left as they are (the gestures were validated on an A17 with them, 20/12/2026).
    await this.home();
    return true;
  }

  async restore(): Promise<void> {
    await this.run('input keyevent KEYCODE_HOME');
  }

  /** The Home screen on its default page, read at rest (HOME again while another page or another screen shows), or null
   *  after three tries (what showed written in the raw log). */
  private async defaultPage(): Promise<UiNode[] | null> {
    let seen = 'nothing read';
    for (let i = 0; i < 3; i++) {
      await this.home();
      const nodes = await this.dump();
      if (!nodes) { seen = 'nothing read'; continue; }
      const page = nodes.find((n) => /\bPage\s+\d+\s+(?:sur|of)\s+\d+/i.test(n.desc) && n.cls === 'android.widget.LinearLayout');
      if (nodes.some((n) => n.id.endsWith(':id/wsCellLayout')) && (!page || /défaut|default/i.test(page.desc))) return nodes;
      seen = page ? page.desc.slice(0, 80) : [...new Set(nodes.map((n) => n.id.split('/').pop()).filter(Boolean))].slice(0, 6).join(', ');
      await this.d.sleep(1500);
    }
    this.d.log(`[home] the default page of the Home screen not shown (${seen})`);
    return null;
  }

  private onDefaultPage(nodes: UiNode[], label: string): boolean {
    const layouts = nodes.filter((n) => n.id.endsWith(':id/wsCellLayout'));
    if (!layouts.length) return false;
    const L = layouts.reduce((a, b) => (b.x2 - b.x1 > a.x2 - a.x1 ? b : a));
    return nodes.some((n) => /:id\/icon_container$/.test(n.id) && labelOf(n, label) && cx(n) > L.x1 && cx(n) < L.x2 && cy(n) > L.y1 && cy(n) < L.y2);
  }

  /** The icon in the Apps screen: opened from home, back to its first page, then page by page. */
  private async findInDrawer(label: string): Promise<UiNode | null> {
    // 1.0.26: opened again when the first swipe did not show it; what each page showed written when the label is not found.
    for (let attempt = 0; attempt < 2; attempt++) {
      const hit = await this.searchDrawer(label);
      if (hit !== undefined) return hit;
    }
    this.d.log(`[home] ${label}: the Apps screen did not open`);
    return null;
  }

  /** One opening of the Apps screen, its pages read from the first: the icon, null (not there), undefined (not opened). */
  private async searchDrawer(label: string): Promise<UiNode | null | undefined> {
    const { W, H } = this;
    await this.home();
    await this.run(`input swipe ${W / 2} ${Math.round(H * 0.7)} ${W / 2} ${Math.round(H * 0.2)} 250`);
    await this.d.sleep(2000);
    for (let i = 0; i < 3; i++) {
      await this.run(`input swipe ${Math.round(W * 0.15)} ${Math.round(H / 2)} ${Math.round(W * 0.85)} ${Math.round(H / 2)} 250`);
      await this.d.sleep(600);
    }
    await this.d.sleep(800);
    let last = '';
    const seen: string[] = [];
    for (let p = 0; p < 8; p++) {
      const nodes = await this.dump();
      if (!nodes || !nodes.some((n) => n.id.endsWith(':id/apps_screen'))) {
        if (p === 0) return undefined;
        break;
      }
      const icons = nodes.filter((n) => /:id\/(icon_container|folder_icon_container)$/.test(n.id));
      const hit = icons.find((n) => labelOf(n, label));
      if (hit) return hit;
      const sig = icons.map((n) => n.desc).join('|');
      if (sig === last) break;
      last = sig;
      seen.push(`${icons.length}: ${icons.slice(0, 3).map((n) => n.desc).join(', ')}`);
      await this.run(`input swipe ${Math.round(W * 0.85)} ${Math.round(H / 2)} ${Math.round(W * 0.15)} ${Math.round(H / 2)} 250`);
      await this.d.sleep(1000);
    }
    this.d.log(`[home] ${label}: not in the Apps screen (${seen.join(' / ').slice(0, 300)})`);
    return null;
  }

  /** Each label on the default page, dragged from the Apps screen when it is not there yet. The labels there at the end. */
  async placeIcons(labels: string[]): Promise<string[]> {
    const { W, H } = this;
    const placed: string[] = [];
    for (const label of labels) {
      const page = await this.defaultPage();
      if (!page) return placed;
      if (this.onDefaultPage(page, label)) { placed.push(label); continue; }
      // The free cell read on the default page at rest (the drag shows that page, at the same place): the reading in the
      // middle of the drag, when it works, only confirms it.
      const before = gridOf(page);
      const rest = before ? freeCell(before) : null;
      if (!rest) {
        this.d.log(before ? `[home] ${label}: the first page is full (${before.cols}x${before.rows})` : `[home] ${label}: no grid on the Home screen read`);
        continue;
      }
      const icon = await this.findInDrawer(label);
      if (!icon) continue;
      const x = cx(icon);
      const y = cy(icon);
      const [tx, ty] = rest;
      // 1.0.26, validated on an A17 (20/12/2026): a long press, a small move that starts the drag, then 2 s for One UI to
      // leave the Apps screen for the default page of the Home screen (a move during that change cancelled the drag
      // of 1.0.21 to 1.0.25), then straight into the free cell: no occupied cell hovered (a hover pushes what is there).
      await this.run(`input motionevent DOWN ${x} ${y}; sleep 1.2; input motionevent MOVE ${x + 10} ${y - 15}; sleep 2; input motionevent MOVE ${tx} ${ty - Math.round(14 * this.dp)}; sleep 1.5; input motionevent MOVE ${tx} ${ty}; sleep 1; input motionevent UP ${tx} ${ty}`);
      await this.d.sleep(1500);
      await this.home();
      const after = await this.dump();
      if (after && this.onDefaultPage(after, label)) placed.push(label);
      else this.d.log(`[home] ${label}: not found on the first page after the drop`);
    }
    return placed;
  }

  /** The copies of the labels on the pages after the default one removed (long press, « Supprimer »), then a page left
   *  empty (the edit mode, its trash button at the top). */
  async removeCopies(labels: string[]): Promise<void> {
    if (!labels.length) return;
    const { W, H } = this;
    await this.home();
    const first = await this.dump();
    const total = Math.max(0, ...(first ?? []).map((n) => /\bPage\s+\d+\s+(?:sur|of)\s+(\d+)/i.exec(n.desc)).filter((m): m is RegExpExecArray => !!m).map((m) => +m[1]));
    // What the default page shows: a page that shows the same is the default page still (the swipe did nothing), never
    // a page to remove anything from.
    if (!first) return;
    const firstSig = pageSignature(first);
    for (let p = 2; p <= Math.min(total, 6); p++) {
      await this.run(`input swipe ${Math.round(W * 0.88)} ${Math.round(H / 2)} ${Math.round(W * 0.12)} ${Math.round(H / 2)} 250`);
      await this.d.sleep(1000);
      for (let k = 0; k < 6; k++) {
        const nodes = await this.dump();
        const g = nodes ? gridOf(nodes) : null;
        if (!nodes || !g) return;
        if (pageSignature(nodes) === firstSig) { this.d.log(`[home] page ${p}: still the first page, nothing removed`); await this.home(); return; }
        const inPage = (n: UiNode): boolean => cx(n) > g.x && cx(n) < g.x + g.cols * g.w && cy(n) > g.y && cy(n) < g.y + g.rows * g.h;
        const copy = nodes.find((n) => /:id\/icon_container$/.test(n.id) && inPage(n) && labels.some((l) => labelOf(n, l)));
        if (!copy) {
          // A page left empty: removed, and the pages after it are not looked at (they moved by one).
          if (!g.used.some((row) => row.some(Boolean))) { await this.deleteEmptyPage(g); return; }
          break;
        }
        await this.run(`input swipe ${cx(copy)} ${cy(copy)} ${cx(copy)} ${cy(copy)} 1200`);
        await this.d.sleep(1000);
        // Its menu is read once (One UI blurs the page behind it: uiautomator may never get an idle state there).
        const menu = await this.dump(1);
        const remove = menu?.find((n) => /:id\/global_option_item$/.test(n.id) && REMOVE_RE.test(n.desc));
        if (!remove) { await this.run('input keyevent KEYCODE_BACK'); this.d.log(`[home] ${copy.desc}: no « Supprimer » on its menu`); return; }
        await this.tap(remove);
        await this.d.sleep(1200);
        this.d.log(`[home] ${copy.desc}: copy removed from page ${p}`);
      }
    }
    await this.home();
  }

  private async deleteEmptyPage(g: Grid): Promise<void> {
    await this.run(`input swipe ${Math.round(g.x + g.cols * g.w / 2)} ${Math.round(g.y + g.rows * g.h / 2)} ${Math.round(g.x + g.cols * g.w / 2)} ${Math.round(g.y + g.rows * g.h / 2)} 1200`);
    await this.d.sleep(1200);
    const nodes = await this.dump();
    const del = nodes?.find((n) => n.y2 < this.H * 0.2 && n.x1 > this.W / 2 && (/delete|remove/i.test(n.id) || REMOVE_RE.test(n.desc)));
    if (del) { await this.tap(del); await this.d.sleep(1200); this.d.log('[home] empty page removed'); }
    else this.d.log('[home] empty page left (no delete button found)');
    await this.home();
  }

  /** « Horloge numérique » 4x2 on the first free 4x2 block of the default page; nothing when a digital clock widget is
   *  already there (on any page). */
  async addClockWidget(): Promise<boolean> {
    const { W, H } = this;
    const hasWidget = async (): Promise<boolean> => clockWidgetPlaced((await this.run('dumpsys appwidget')).stdout);
    if (await hasWidget()) return true;
    await this.home();
    const page = await this.dump();
    const g = page ? gridOf(page) : null;
    const block = g ? freeBlock(g, Math.min(4, g.cols), 2) : null;
    if (!block) { this.d.log('[home] clock widget: no free 4x2 block on the first page'); return false; }
    // The edit mode by a long press on an empty cell, then « Widgets ».
    await this.run(`input swipe ${block.first[0]} ${block.first[1]} ${block.first[0]} ${block.first[1]} 1200`);
    await this.d.sleep(1200);
    const edit = await this.dump();
    const widgets = edit?.find((n) => n.text === 'Widgets');
    if (!widgets) { this.d.log('[home] clock widget: no « Widgets » in the edit mode'); await this.home(); return false; }
    await this.tap(widgets);
    await this.d.sleep(2000);
    const picker = await this.dump();
    const search = picker?.find((n) => n.id.endsWith(':id/searchView'));
    if (!search) { this.d.log('[home] clock widget: no search in the picker'); await this.home(); return false; }
    await this.tap(search);
    await this.d.sleep(1200);
    await this.run(`input text ${WIDGET_SEARCH}`);
    await this.d.sleep(1500);
    const results = await this.dump();
    const header = results?.find((n) => n.id.endsWith(':id/header_label') && CLOCK_LABELS.includes(n.text));
    if (!header) { this.d.log('[home] clock widget: « Horloge numérique » not found'); await this.home(); return false; }
    await this.tap(header);
    await this.d.sleep(2500);
    const px = Math.round(W / 2);
    const py = header.y2 + Math.round(WIDGET_4X2_BELOW_DP * this.dp);
    if (py > H * 0.92) { this.d.log('[home] clock widget: the preview is off the screen'); await this.home(); return false; }
    const [tx, ty] = block.centre;
    // The gesture of 20/12/2026 on the A17: up out of the picker (it closes, the default page shows), then up to the
    // top bar, then straight onto the free block (nothing hovered on the way), held, dropped.
    const top = Math.round(H * 0.025);
    await this.run(`input motionevent DOWN ${px} ${py}; sleep 1.2; input motionevent MOVE ${px + 5} ${py - 25}; input motionevent MOVE ${px} ${py - Math.round(94 * this.dp)}; sleep 1.5; input motionevent MOVE ${px} ${top}; sleep 1; input motionevent MOVE ${tx} ${ty + 10}; sleep 1.5; input motionevent MOVE ${tx} ${ty}; sleep 1; input motionevent UP ${tx} ${ty}`);
    await this.d.sleep(2000);
    await this.home();
    const ok = await hasWidget();
    this.d.log(ok ? '[home] clock widget added' : '[home] clock widget: not added');
    return ok;
  }

  /** The notifications only (another launcher than Samsung's): the screen woken, the shade cleared. */
  async clearOnly(): Promise<boolean> {
    const s = await this.run('wm size');
    const size = [...s.stdout.matchAll(/size:\s*(\d+)x(\d+)/g)].pop();
    if (size) { this.W = +size[1]; this.H = +size[2]; }
    await this.run('input keyevent KEYCODE_WAKEUP');
    await this.d.sleep(800);
    return this.clearNotifications();
  }

  /** The shade opened, « Effacer » (com.android.systemui:id/clear_all) pressed, the shade closed. */
  async clearNotifications(): Promise<boolean> {
    await this.run('cmd statusbar expand-notifications');
    await this.d.sleep(1500);
    let nodes = await this.dump();
    let btn = nodes?.find((n) => n.id === 'com.android.systemui:id/clear_all');
    if (!btn && nodes) {
      await this.run(`input swipe ${Math.round(this.W / 2)} ${Math.round(this.H * 0.8)} ${Math.round(this.W / 2)} ${Math.round(this.H * 0.3)} 300`);
      await this.d.sleep(1000);
      nodes = await this.dump();
      btn = nodes?.find((n) => n.id === 'com.android.systemui:id/clear_all');
    }
    if (btn) await this.tap(btn);
    await this.d.sleep(1000);
    await this.run('cmd statusbar collapse');
    if (!btn) this.d.log('[home] notifications: no « Effacer » button (nothing to clear)');
    return !!btn;
  }
}
