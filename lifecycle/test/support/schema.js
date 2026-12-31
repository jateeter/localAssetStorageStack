// A JSON Schema (draft 2020-12) validator for the keywords lifecycle/schemas/
// uses, and no others: the service keeps one runtime dependency (lass#58), so
// the tests carry their own. Any keyword outside SUPPORTED makes the schema
// fail to load, so a schema change cannot be silently half-checked.
import fs from 'node:fs';

const SUPPORTED = new Set([
  '$schema', '$id', '$ref', '$defs', '$comment', 'title', 'description', 'deprecated',
  'type', 'enum', 'const', 'required', 'properties', 'additionalProperties', 'items',
  'minItems', 'uniqueItems', 'minLength', 'pattern', 'format', 'minimum', 'maximum',
  'allOf', 'anyOf', 'oneOf', 'not', 'if', 'then'
]);
// Keywords whose value is data, not a subschema.
const DATA = new Set(['enum', 'const', 'required', 'description', '$comment', 'title', 'examples']);

function checkKeywords(node, at) {
  if (Array.isArray(node)) { node.forEach((x, i) => checkKeywords(x, `${at}/${i}`)); return; }
  if (node === null || typeof node !== 'object') return;
  for (const [k, v] of Object.entries(node)) {
    if (!SUPPORTED.has(k)) throw new Error(`schema keyword ${k} at ${at || '/'} is not supported by test/support/schema.js`);
    if (k === 'properties' || k === '$defs') for (const [n, s] of Object.entries(v)) checkKeywords(s, `${at}/${k}/${n}`);
    else if (!DATA.has(k)) checkKeywords(v, `${at}/${k}`);
  }
}

const typeOf = (v) => (v === null ? 'null' : Array.isArray(v) ? 'array' : Number.isInteger(v) ? 'integer' : typeof v);
const typeMatches = (v, t) => t === typeOf(v) || (t === 'number' && typeof v === 'number');
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const FORMATS = {
  uri: (s) => { try { return !!new URL(s).protocol; } catch { return false; } },
  'date-time': (s) => /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(s) && !Number.isNaN(Date.parse(s))
};

export function loadSchema(file) {
  const root = JSON.parse(fs.readFileSync(file, 'utf8'));
  checkKeywords(root, '');
  const resolve = (ref) => {
    if (!ref.startsWith('#/')) throw new Error(`only local $ref is supported: ${ref}`);
    return ref.slice(2).split('/').reduce((o, p) => {
      const next = o?.[p.replace(/~1/g, '/').replace(/~0/g, '~')];
      if (next === undefined) throw new Error(`unresolved $ref ${ref}`);
      return next;
    }, root);
  };

  function check(s, v, at, errs) {
    if (s === true) return;
    if (s === false) { errs.push(`${at}: no value is allowed here`); return; }
    if (s.$ref) check(resolve(s.$ref), v, at, errs);
    if (s.type !== undefined) {
      const ts = [].concat(s.type);
      if (!ts.some((t) => typeMatches(v, t))) { errs.push(`${at}: is ${typeOf(v)}, not ${ts.join(' or ')}`); return; }
    }
    if (s.enum && !s.enum.some((x) => equal(x, v))) errs.push(`${at}: ${JSON.stringify(v)} is not one of ${JSON.stringify(s.enum)}`);
    if ('const' in s && !equal(s.const, v)) errs.push(`${at}: is not ${JSON.stringify(s.const)}`);
    if (typeof v === 'string') {
      if (s.minLength !== undefined && [...v].length < s.minLength) errs.push(`${at}: shorter than ${s.minLength}`);
      if (s.pattern && !new RegExp(s.pattern, 'u').test(v)) errs.push(`${at}: ${JSON.stringify(v)} does not match ${s.pattern}`);
      if (s.format && FORMATS[s.format] && !FORMATS[s.format](v)) errs.push(`${at}: ${JSON.stringify(v)} is not a ${s.format}`);
    }
    if (typeof v === 'number') {
      if (s.minimum !== undefined && v < s.minimum) errs.push(`${at}: ${v} < ${s.minimum}`);
      if (s.maximum !== undefined && v > s.maximum) errs.push(`${at}: ${v} > ${s.maximum}`);
    }
    if (Array.isArray(v)) {
      if (s.minItems !== undefined && v.length < s.minItems) errs.push(`${at}: fewer than ${s.minItems} items`);
      if (s.uniqueItems && new Set(v.map((x) => JSON.stringify(x))).size !== v.length) errs.push(`${at}: items are not unique`);
      if (s.items !== undefined) v.forEach((x, i) => check(s.items, x, `${at}/${i}`, errs));
    }
    if (typeOf(v) === 'object') {
      for (const k of s.required || []) if (!(k in v)) errs.push(`${at}: missing ${k}`);
      const props = s.properties || {};
      for (const [k, x] of Object.entries(v)) {
        if (k in props) check(props[k], x, `${at}/${k}`, errs);
        else if (s.additionalProperties !== undefined) {
          if (s.additionalProperties === false) errs.push(`${at}: unexpected property ${k}`);
          else check(s.additionalProperties, x, `${at}/${k}`, errs);
        }
      }
    }
    const passes = (sub) => { const e = []; check(sub, v, at, e); return e.length === 0; };
    for (const sub of s.allOf || []) check(sub, v, at, errs);
    if (s.anyOf && !s.anyOf.some(passes)) errs.push(`${at}: matches none of anyOf`);
    if (s.oneOf && s.oneOf.filter(passes).length !== 1) errs.push(`${at}: matches ${s.oneOf.filter(passes).length} of oneOf, not exactly 1`);
    if (s.not && passes(s.not)) errs.push(`${at}: matches a schema it must not`);
    if (s.if && passes(s.if) && s.then) check(s.then, v, at, errs);
  }

  return { root, validate: (value) => { const errs = []; check(root, value, '', errs); return errs; } };
}
