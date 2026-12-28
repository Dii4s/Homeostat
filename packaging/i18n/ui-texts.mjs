// Textes de l'interface, en JSON : { keys: [clés à traduire], bare: [textes oubliés, hors de T] }.
// Usage : node packaging/i18n/ui-texts.mjs   (paquets npm acorn et acorn-walk, cherchés dans NODE_PATH)
import { createRequire } from 'module';
import fs from 'fs';
import path from 'path';
import vm from 'vm';

const require = createRequire(path.join(process.env.NODE_PATH || '.', 'x.js'));
const load = (m) => { try { return require(path.join(process.env.NODE_PATH || 'node_modules', m)); } catch { return createRequire(import.meta.url)(m); } };
const acorn = load('acorn'), walk = load('acorn-walk');
const UI = new URL('../../crates/server/ui/', import.meta.url);
const read = (f) => fs.readFileSync(new URL(f, UI), 'utf8');
const ctx = vm.createContext({});
vm.runInContext(`${read('i18n.js')};globalThis.I = I18N`, ctx);

const keys = new Set(), bare = [];
const join = (strings) => strings.reduce((a, s, i) => `${a}\uE000${i - 1}\uE001${s}`);
const texts = (strings, flat) => { const v = []; ctx.I.walk(join(strings), (k, _v, _t, same) => { v.push(k); return same; }, flat); return v; };
// Sélecteurs, adresses, commandes : jamais du texte.
const CODE = /^([/#[.&?$]|https?:|\{\$|\{0\}:|[a-z]+[[,]|(use strict|application\/json|same-origin|danger solid|alert warn|form input)$|(toast|count|alert) \{0\}$|(curl|apt-get|systemctl) )/;
const looksLikeText = (k) => !CODE.test(k) && /[À-ÿœ]|\p{L}[\p{L}'’,]* \p{L}/u.test(k);
const cooked = (n) => n.quasis.map((q) => q.value.cooked);

walk.ancestor(acorn.parse(read('app.js'), { ecmaVersion: 'latest', locations: true }), {
  TaggedTemplateExpression(n) { if (n.tag.name === 'T') texts(cooked(n.quasi)).forEach((k) => keys.add(k)); },
  CallExpression(n) {
    const f = n.callee.name;
    if (f === 'T' && n.arguments[0].type === 'Literal') texts([n.arguments[0].value]).forEach((k) => keys.add(k));
    if (f === 'plural') {
      const [one, several] = n.arguments.slice(1).map((a) => a.value);
      if (!one) bare.push(`ligne ${n.loc.start.line} : nom non littéral dans plural()`);
      else { keys.add(one); keys.add(several || `${one}s`); }
    }
  },
  Literal(n, _s, anc) { if (typeof n.value === 'string') check([n.value], n, anc); },
  TemplateLiteral(n, _s, anc) { check(cooked(n), n, anc); },
});
function check(strings, n, anc) {
  const p = anc[anc.length - 2];
  if (p.type === 'TaggedTemplateExpression' || (p.type === 'CallExpression' && ['T', 'plural', '$', '$$', 'api'].includes(p.callee.name))) return;
  texts(strings).filter(looksLikeText).forEach((k) => bare.push(`ligne ${n.loc.start.line} : ${k}`));
}
const body = read('index.html').split('<body>')[1].replace(/<script[^]*$/, '');
texts([body], true).forEach((k) => keys.add(k));

console.log(JSON.stringify({ keys: [...keys], bare }, null, 1));
