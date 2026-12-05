// =============================================================================
// A strict XML reader, without dependency (P0-7 §4.5, D12): what an AppConfig specification file needs and nothing
// more, bounded so that a file of a tenant costs bounded work. Pure: the unit tests load it.
//   - UTF-8 only (a BOM admitted; an XML declaration naming another encoding refused);
//   - no DTD at all: any <!DOCTYPE …> is refused (so no entity declaration, no external entity, no "billion laughs");
//   - references: the five predefined entities (&amp; &lt; &gt; &quot; &apos;) and character references of a
//     character XML 1.0 allows; any other reference is refused;
//   - processing instructions only in the prolog (the XML declaration, <?xml-stylesheet …?>…), refused anywhere
//     else; comments skipped; CDATA sections read as text;
//   - 256 KiB at most, 24 levels of elements at most, 50 000 nodes (elements, texts, comments) at most;
//   - attributes: name="value" or name='value', no '<' in a value, a name given twice refused;
//   - one root element, nothing but white space, comments and processing instructions after it.
// The tree: { name, attrs, children, text } where text is the concatenation of the element's own character data
// (its children's excluded), as read (white space kept: the reader of the format trims what it needs).
// =============================================================================

export interface XmlElement {
  name: string;
  attrs: Record<string, string>;
  children: XmlElement[];
  text: string;
}

export const STRICT_XML_MAX_BYTES = 256 * 1024;
export const STRICT_XML_MAX_DEPTH = 24;
export const STRICT_XML_MAX_NODES = 50_000;

export type StrictXmlErrorCode = 'too_large' | 'encoding' | 'doctype' | 'entity' | 'processing_instruction' | 'too_deep'
  | 'too_many_nodes' | 'malformed';

export class StrictXmlError extends Error {
  readonly code: StrictXmlErrorCode;
  /** The offset in the text where the reader stopped (never a piece of the content). */
  readonly offset: number;
  constructor(code: StrictXmlErrorCode, message: string, offset = 0) {
    super(message);
    this.name = 'StrictXmlError';
    this.code = code;
    this.offset = offset;
  }
}

// A name of XML 1.0, restricted to what a file of this kind uses (ASCII letters, digits, '_', '-', '.', ':').
const NAME_RE = /^[A-Za-z_:][A-Za-z0-9_:.-]{0,127}/;
const SPACE = new Set([' ', '\t', '\r', '\n']);

/** Is a code point a character XML 1.0 allows? */
function xmlChar(cp: number): boolean {
  return cp === 0x9 || cp === 0xa || cp === 0xd || (cp >= 0x20 && cp <= 0xd7ff) || (cp >= 0xe000 && cp <= 0xfffd)
    || (cp >= 0x10000 && cp <= 0x10ffff);
}

/** A character XML 1.0 forbids (controls, lone surrogates, U+FFFE, U+FFFF): its index, or -1. */
function forbiddenCharAt(s: string): number {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const n = s.charCodeAt(i + 1);
      if (!(n >= 0xdc00 && n <= 0xdfff)) return i;
      i++;
      continue;
    }
    if (c >= 0xdc00 && c <= 0xdfff) return i;
    if (!xmlChar(c)) return i;
  }
  return -1;
}

class Reader {
  readonly s: string;
  i = 0;
  nodes = 0;
  constructor(s: string) { this.s = s; }

  fail(code: StrictXmlErrorCode, message: string): never { throw new StrictXmlError(code, message, this.i); }
  startsWith(t: string): boolean { return this.s.startsWith(t, this.i); }
  count(): void { if (++this.nodes > STRICT_XML_MAX_NODES) this.fail('too_many_nodes', `more than ${STRICT_XML_MAX_NODES} nodes`); }
  skipSpace(): void { while (this.i < this.s.length && SPACE.has(this.s[this.i])) this.i++; }

  name(): string {
    const m = NAME_RE.exec(this.s.slice(this.i, this.i + 129));
    if (!m) this.fail('malformed', 'a name was expected');
    this.i += m[0].length;
    return m[0];
  }

  /** Character data with its references resolved (the five predefined entities and valid character references). */
  decode(raw: string): string {
    if (!raw.includes('&')) return raw;
    let out = '';
    let last = 0;
    for (let k = raw.indexOf('&'); k >= 0; k = raw.indexOf('&', last)) {
      out += raw.slice(last, k);
      const end = raw.indexOf(';', k);
      if (end < 0 || end - k > 12) this.fail('entity', 'an unterminated reference');
      const ref = raw.slice(k + 1, end);
      if (ref === 'amp') out += '&';
      else if (ref === 'lt') out += '<';
      else if (ref === 'gt') out += '>';
      else if (ref === 'quot') out += '"';
      else if (ref === 'apos') out += "'";
      else if (/^#x[0-9A-Fa-f]{1,6}$/.test(ref) || /^#[0-9]{1,7}$/.test(ref)) {
        const cp = ref[1] === 'x' ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10);
        if (!xmlChar(cp)) this.fail('entity', 'a character reference of a character XML forbids');
        out += String.fromCodePoint(cp);
      } else this.fail('entity', 'an entity other than the five predefined ones');
      last = end + 1;
    }
    return out + raw.slice(last);
  }

  comment(): void {
    const end = this.s.indexOf('-->', this.i + 4);
    if (end < 0) this.fail('malformed', 'an unterminated comment');
    if (this.s.slice(this.i + 4, end).includes('--')) this.fail('malformed', "'--' inside a comment");
    this.count();
    this.i = end + 3;
  }

  processingInstruction(prolog: boolean): void {
    if (!prolog) this.fail('processing_instruction', 'a processing instruction outside the prolog');
    const end = this.s.indexOf('?>', this.i + 2);
    if (end < 0) this.fail('malformed', 'an unterminated processing instruction');
    const body = this.s.slice(this.i + 2, end);
    const target = /^[A-Za-z_:][A-Za-z0-9_:.-]*/.exec(body)?.[0] ?? '';
    if (!target) this.fail('malformed', 'a processing instruction without a target');
    if (target.toLowerCase() === 'xml') {
      if (this.i !== 0) this.fail('malformed', 'the XML declaration is not at the start');
      const enc = /\bencoding\s*=\s*["']([^"']*)["']/.exec(body)?.[1];
      if (enc !== undefined && !/^utf-?8$/i.test(enc)) this.fail('encoding', 'an encoding other than UTF-8');
    }
    this.count();
    this.i = end + 2;
  }

  /** White space, comments and processing instructions (prolog or epilog); a DOCTYPE is refused. */
  misc(prolog: boolean): void {
    for (;;) {
      this.skipSpace();
      if (this.startsWith('<!--')) { this.comment(); continue; }
      if (this.startsWith('<?')) { this.processingInstruction(prolog); continue; }
      if (this.startsWith('<!DOCTYPE') || this.startsWith('<!doctype')) this.fail('doctype', 'a DTD (DOCTYPE) is refused');
      if (this.startsWith('<!ENTITY') || this.startsWith('<!ELEMENT') || this.startsWith('<!ATTLIST')) this.fail('doctype', 'a declaration of a DTD is refused');
      return;
    }
  }

  attributes(): { attrs: Record<string, string>; empty: boolean } {
    const attrs: Record<string, string> = Object.create(null) as Record<string, string>;
    for (;;) {
      const before = this.i;
      this.skipSpace();
      if (this.startsWith('/>')) { this.i += 2; return { attrs: { ...attrs }, empty: true }; }
      if (this.startsWith('>')) { this.i += 1; return { attrs: { ...attrs }, empty: false }; }
      if (this.i === before) this.fail('malformed', 'white space was expected before an attribute');
      const name = this.name();
      this.skipSpace();
      if (this.s[this.i] !== '=') this.fail('malformed', "'=' was expected");
      this.i++;
      this.skipSpace();
      const q = this.s[this.i];
      if (q !== '"' && q !== "'") this.fail('malformed', 'a quoted value was expected');
      const end = this.s.indexOf(q, this.i + 1);
      if (end < 0) this.fail('malformed', 'an unterminated attribute value');
      const raw = this.s.slice(this.i + 1, end);
      if (raw.includes('<')) this.fail('malformed', "'<' inside an attribute value");
      if (Object.prototype.hasOwnProperty.call(attrs, name)) this.fail('malformed', 'an attribute given twice');
      if (name === '__proto__') this.fail('malformed', 'a reserved attribute name');
      attrs[name] = this.decode(raw).replace(/[\t\r\n]/g, ' ');
      this.i = end + 1;
    }
  }

  element(depth: number): XmlElement {
    if (depth > STRICT_XML_MAX_DEPTH) this.fail('too_deep', `more than ${STRICT_XML_MAX_DEPTH} levels of elements`);
    if (this.s[this.i] !== '<') this.fail('malformed', 'an element was expected');
    this.i++;
    this.count();
    const name = this.name();
    const { attrs, empty } = this.attributes();
    const el: XmlElement = { name, attrs, children: [], text: '' };
    if (empty) return el;
    let text = '';
    for (;;) {
      if (this.i >= this.s.length) this.fail('malformed', `<${name}> is not closed`);
      const lt = this.s.indexOf('<', this.i);
      if (lt < 0) this.fail('malformed', `<${name}> is not closed`);
      if (lt > this.i) {
        const raw = this.s.slice(this.i, lt);
        if (raw.includes(']]>')) this.fail('malformed', "']]>' in character data");
        this.count();
        text += this.decode(raw);
        this.i = lt;
      }
      if (this.startsWith('</')) {
        this.i += 2;
        const close = this.name();
        this.skipSpace();
        if (this.s[this.i] !== '>') this.fail('malformed', "'>' was expected");
        this.i++;
        if (close !== name) this.fail('malformed', `</${close}> closes <${name}>`);
        el.text = text;
        return el;
      }
      if (this.startsWith('<!--')) { this.comment(); continue; }
      if (this.startsWith('<![CDATA[')) {
        const end = this.s.indexOf(']]>', this.i + 9);
        if (end < 0) this.fail('malformed', 'an unterminated CDATA section');
        this.count();
        text += this.s.slice(this.i + 9, end);
        this.i = end + 3;
        continue;
      }
      if (this.startsWith('<?')) this.processingInstruction(false);
      if (this.startsWith('<!')) this.fail(this.startsWith('<!DOCTYPE') || this.startsWith('<!ENTITY') ? 'doctype' : 'malformed', 'a declaration inside an element');
      el.children.push(this.element(depth + 1));
    }
  }
}

/** Reads an XML document (bytes in UTF-8, or a string). Throws StrictXmlError. */
export function parseStrictXml(input: Buffer | string): XmlElement {
  let text: string;
  if (typeof input === 'string') {
    if (Buffer.byteLength(input, 'utf8') > STRICT_XML_MAX_BYTES) throw new StrictXmlError('too_large', `more than ${STRICT_XML_MAX_BYTES} bytes`);
    text = input;
  } else {
    if (input.length > STRICT_XML_MAX_BYTES) throw new StrictXmlError('too_large', `more than ${STRICT_XML_MAX_BYTES} bytes`);
    if ((input[0] === 0xfe && input[1] === 0xff) || (input[0] === 0xff && input[1] === 0xfe)) throw new StrictXmlError('encoding', 'UTF-16 is refused');
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(input);
    } catch {
      throw new StrictXmlError('encoding', 'not UTF-8');
    }
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  const bad = forbiddenCharAt(text);
  if (bad >= 0) throw new StrictXmlError('malformed', 'a character XML 1.0 forbids', bad);
  const r = new Reader(text);
  r.misc(true);
  if (r.i >= text.length || text[r.i] !== '<') r.fail('malformed', 'a root element was expected');
  const root = r.element(1);
  r.misc(false);
  if (r.i < text.length) r.fail('malformed', 'content after the root element');
  return root;
}

/** The child elements of a name (namespace prefix ignored). */
export function childrenNamed(el: XmlElement, name: string): XmlElement[] {
  return el.children.filter((c) => localName(c.name) === name);
}

/** The name without its namespace prefix. */
export function localName(name: string): string {
  const k = name.indexOf(':');
  return k >= 0 ? name.slice(k + 1) : name;
}
