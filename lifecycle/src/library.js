// The asset library (owner, 2026-12-14): shared assets the suite's services
// depend on, kept within this service, versioned, and served with the SHA-256
// of each entry's RFC 8785 form. The files are `library/<group>/<name>.json`,
// part of the image. An entry is data, not a pod document: it has no revisions
// and no frames, and changing one is a change to this repository.
//
// The first entry is the transport profile's signature list
// (transport-profile/signature-algorithms): the TLS 1.3 signature schemes a
// RealityEngine endpoint offers. This service applies it to its own listener
// (app.js tlsServerOptions); RealityEngine_CI config/transport-profile.json
// names it by its SHA-256, and RealityEngine_CI
// scripts/check-transport-signatures.py holds the engines that set a list to it.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { canonical } from './integrity.js';

export const LIBRARY_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'library');

const NAME = /^[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9-]*$/;

export function entryProblems(entry, file) {
  const p = [];
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return ['not an object'];
  if (typeof entry.name !== 'string' || !NAME.test(entry.name)) p.push('name must be <group>/<name>');
  else if (file && `${entry.name}.json` !== file) p.push(`its name ${entry.name} is not its path ${file}`);
  if (typeof entry.version !== 'string' || !/^\d+\.\d+\.\d+$/.test(entry.version)) p.push('version must be MAJOR.MINOR.PATCH');
  if (typeof entry.description !== 'string' || !entry.description) p.push('description required');
  if (entry.name === 'transport-profile/signature-algorithms') {
    if (!Array.isArray(entry.iana) || !entry.iana.length || !entry.iana.every((s) => typeof s === 'string' && s)) p.push('iana must list the schemes');
    if (typeof entry.openssl !== 'string' || entry.openssl.split(':').length !== entry.iana?.length) p.push('openssl must name the same schemes as iana, one each');
  }
  return p;
}

export function loadLibrary(dir = LIBRARY_DIR) {
  const entries = new Map();
  for (const group of fs.readdirSync(dir).sort()) {
    const gdir = path.join(dir, group);
    if (!fs.statSync(gdir).isDirectory()) continue;
    for (const f of fs.readdirSync(gdir).filter((x) => x.endsWith('.json')).sort()) {
      const rel = `${group}/${f}`;
      const entry = JSON.parse(fs.readFileSync(path.join(gdir, f), 'utf8'));
      const problems = entryProblems(entry, rel);
      if (problems.length) throw new Error(`library ${rel}: ${problems.join('; ')}`);
      entries.set(entry.name, { entry, sha256: crypto.createHash('sha256').update(canonical(entry)).digest('hex') });
    }
  }
  return entries;
}

let cached = null;
const library = () => (cached ||= loadLibrary());

// The OpenSSL form of the library's signature list, for a TLS listener.
export function sigalgsOf() {
  return library().get('transport-profile/signature-algorithms').entry.openssl;
}

export function mountLibrary({ route, need }) {
  route('GET', '/library', () => [200, [...library().values()].map(({ entry, sha256 }) => ({ name: entry.name, version: entry.version, sha256 }))]);
  route('GET', '/library/:group/:name', ({ params }) => {
    const found = library().get(`${params.group}/${params.name}`);
    need(found, 404, 'library entry not found');
    return [200, { ...found.entry, sha256: found.sha256 }];
  });
}
