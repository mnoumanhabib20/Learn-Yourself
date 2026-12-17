import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const root = path.resolve(__dirname, '..');
const dist = path.join(root, 'dist');

const entryHtml = path.join(root, 'Qwen_html_20261214_p8fhtl3rt.html');
const firebaseCfg = path.join(root, 'firebase-applet-config.json');

if (!fs.existsSync(entryHtml)) {
  console.error('Missing Qwen_html_20261214_p8fhtl3rt.html');
  process.exit(1);
}
if (!fs.existsSync(firebaseCfg)) {
  console.error('Missing firebase-applet-config.json');
  process.exit(1);
}

fs.rmSync(dist, { recursive: true, force: true });
fs.mkdirSync(dist, { recursive: true });

fs.copyFileSync(entryHtml, path.join(dist, 'index.html'));
fs.copyFileSync(entryHtml, path.join(dist, '404.html'));
fs.copyFileSync(firebaseCfg, path.join(dist, 'firebase-applet-config.json'));
const distAssets = path.join(dist, 'assets');
fs.mkdirSync(distAssets, { recursive: true });
const publicAssets = path.join(root, 'public', 'assets');
if (fs.existsSync(publicAssets)) {
  for (const entry of fs.readdirSync(publicAssets, { withFileTypes: true })) {
    if (entry.name === 'aistudio') continue;
    fs.cpSync(path.join(publicAssets, entry.name), path.join(distAssets, entry.name), { recursive: true });
  }
}
const rootAssets = path.join(root, 'assets');
if (fs.existsSync(rootAssets)) {
  for (const entry of fs.readdirSync(rootAssets, { withFileTypes: true })) {
    if (entry.name === 'aistudio') continue;
    const target = path.join(distAssets, entry.name);
    if (!fs.existsSync(target)) {
      fs.cpSync(path.join(rootAssets, entry.name), target, { recursive: true });
    }
  }
}
fs.writeFileSync(path.join(dist, '.nojekyll'), '');

console.log('Built static GitHub Pages bundle in dist/ (index.html, 404.html, firebase-applet-config.json, assets/, .nojekyll).');
