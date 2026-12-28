/* Langue de l'interface. Le texte français du code sert de clé ; `lang.js`, chargé avant, donne
   la langue de l'application et sa traduction. Un texte non traduit reste en français. */
'use strict';

const I18N = (() => {
  const lang = globalThis.LANG || { code: 'fr', locale: 'fr-FR', ui: {} };
  const has = (k) => Object.prototype.hasOwnProperty.call(lang.ui, k);
  // Balises qui font partie d'une phrase : notées <1>…</1> dans la clé, remises telles quelles.
  const INLINE = /^<\/?(b|strong|code|a|i|em|span|small|br)\b/i;
  const ATTR = /(\s(?:title|placeholder|aria-label|alt)=")([^"]*)(")/g;
  const MARK = /\uE000(\d+)\uE001/g;
  const letters = (s) => /\p{L}{2}/u.test(s.replace(MARK, ''));

  // Texte avec des repères d'expressions → [clé, repères dans l'ordre].
  function keyOf(tokens) {
    const vars = [], tags = [], open = [];
    let key = '';
    for (const x of tokens) {
      if (!x.startsWith('<')) { key += x.replace(MARK, (m) => { vars.push(m); return `{${vars.length - 1}}`; }); continue; }
      if (/^<br/i.test(x)) { tags.push(x); key += `<${tags.length}/>`; }
      else if (x.startsWith('</')) { const n = open.pop(); tags[n - 1] = [tags[n - 1], x]; key += `</${n}>`; }
      else { tags.push(x); open.push(tags.length); key += `<${tags.length}>`; }
    }
    return { key: key.replace(/\s+/g, ' ').trim(), vars, tags };
  }
  // Remet les expressions et les balises dans la traduction.
  const fill = (text, vars, tags) => text.replace(/\{(\d+)\}/g, (m, n) => vars[n] ?? m)
    .replace(/<(\/?)(\d+)(\/?)>/g, (m, end, n, alone) => { const g = tags[n - 1]; return g === undefined ? m : alone ? g : Array.isArray(g) ? g[end ? 1 : 0] : m; });

  // Traduit une phrase, en laissant de côté ce qui l'entoure sans en faire partie.
  function sentence(tokens, use) {
    const before = [], after = [];
    for (;;) {
      if (!tokens.length) break;
      const first = tokens[0], last = tokens[tokens.length - 1];
      if (!first.startsWith('<')) {
        // Une icône collée au texte, des espaces.
        const m = first.match(/^(?:\s|\uE000\d+\uE001(?=[^\s.,:;!?)\uE000%]|\uE000|$))+/);
        if (m) { before.push(m[0]); if (m[0].length === first.length) tokens.shift(); else tokens[0] = first.slice(m[0].length); continue; }
      }
      if (!last.startsWith('<')) {
        const m = last.match(/(?:\s|(?<=[\p{L}\p{N}.\uE001]|^)\uE000\d+\uE001)+$/u);
        if (m) { after.unshift(m[0]); if (m[0].length === last.length) tokens.pop(); else tokens[tokens.length - 1] = last.slice(0, -m[0].length); continue; }
      }
      if (/^<br/i.test(first)) { before.push(tokens.shift()); continue; }
      if (/^<br/i.test(last)) { after.unshift(tokens.pop()); continue; }
      if (tokens.length > 1 && first.startsWith('<') && last.startsWith('</') && pair(tokens) === tokens.length - 1) { before.push(tokens.shift()); after.unshift(tokens.pop()); continue; }
      break;
    }
    if (!letters(tokens.filter((x) => !x.startsWith('<')).join(''))) return before.join('') + tokens.join('') + after.join('');
    const { key, vars, tags } = keyOf(tokens);
    return before.join('') + use(key, vars, tags, tokens.join('')) + after.join('');
  }
  // Rang de la balise qui ferme la première.
  function pair(tokens) {
    let depth = 0;
    for (let i = 0; i < tokens.length; i++) {
      if (!tokens[i].startsWith('<') || /^<br/i.test(tokens[i])) continue;
      depth += tokens[i].startsWith('</') ? -1 : 1;
      if (!depth) return i;
    }
    return -1;
  }

  // Parcourt un morceau de HTML, ou un texte simple. `flat` : aucune balise dans les phrases.
  function walk(html, use, flat = false) {
    const attrs = (tag) => tag.replace(ATTR, (m, a, v, z) => a + sentence([v], use) + z);
    // Attributs seuls : ` title="…"`.
    if (/^\s*[\w-]+="[^"<]*"\s*$/.test(html)) return attrs(html);
    let out = '', run = [], depth = 0;
    const flush = () => { if (run.length) out += depth === 0 ? sentence(run, use) : loose(run); run = []; depth = 0; };
    // Balises mal appariées dans ce morceau : chaque texte à part.
    const loose = (list) => list.map((x) => (x.startsWith('<') ? x : sentence([x], use))).join('');
    for (const x of html.split(/(<\/?[a-zA-Z][^>]*>)/)) {
      if (!x) continue;
      if (!/^<\/?[a-zA-Z]/.test(x)) { run.push(x); continue; }
      if (flat || !INLINE.test(x)) { flush(); out += attrs(x); continue; }
      const close = x.startsWith('</'), br = /^<br/i.test(x);
      // Deux éléments côte à côte sont deux textes.
      const text = run.filter((y) => !y.startsWith('<') || /^<br/i.test(y)), tail = run[run.length - 1] || '';
      if (!close && !br && depth === 0 && text.length && (tail.startsWith('</') || (/^\s+$/.test(tail) && (run[run.length - 2] || '').startsWith('</') && /\n/.test(tail)))) flush();
      if (close && depth === 0) { flush(); out += x; continue; }
      run.push(br || close ? x : attrs(x));
      if (!br) depth += close ? -1 : 1;
    }
    flush();
    return out;
  }

  const look = (key, vars, tags, same) => (has(key) ? fill(lang.ui[key], vars, tags) : same);
  const byCall = new WeakMap(), byText = new Map();
  const pieces = (strings) => {
    const html = strings.reduce((a, s, i) => `${a}\uE000${i - 1}\uE001${s}`);
    return walk(html, look).split(/\uE000(\d+)\uE001/);
  };
  /* T`…${x}…` ou T('…') : textes et attributs traduits, expressions intactes. */
  function t(strings, ...vars) {
    if (typeof strings === 'string') {
      if (!byText.has(strings)) byText.set(strings, lang.code === 'fr' ? strings : pieces([strings])[0]);
      return byText.get(strings);
    }
    if (!byCall.has(strings)) byCall.set(strings, lang.code === 'fr' ? strings.reduce((a, s, i) => (i ? [...a, i - 1, s] : [s]), []) : pieces(strings));
    return byCall.get(strings).reduce((a, x, i) => a + (i % 2 ? vars[x] : x), '');
  }
  // En français, zéro est au singulier ; en anglais et en espagnol, au pluriel.
  const many = (n) => (lang.code === 'fr' ? n > 1 : n !== 1);
  // Textes de la page elle-même.
  function page(root) {
    document.documentElement.lang = lang.code;
    if (lang.code === 'fr') return;
    const it = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (it.nextNode()) it.currentNode.data = walk(it.currentNode.data, look, true);
    for (const a of ['title', 'placeholder', 'aria-label', 'alt']) root.querySelectorAll(`[${a}]`).forEach((e) => e.setAttribute(a, sentence([e.getAttribute(a)], look)));
  }
  return { T: t, many, page, walk, code: lang.code, locale: lang.locale, all: lang.all };
})();
const { T, many } = I18N;
