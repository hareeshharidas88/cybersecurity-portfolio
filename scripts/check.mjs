import { readFileSync, existsSync, statSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { strict as assert } from 'node:assert';
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const dist = resolve(root, 'dist');
const required = ['index.html', 'style.css', 'app.js', 'Hareesh_Haridas_CV.pdf'];
for (const name of required) {
  const path = resolve(dist, name);
  assert.ok(existsSync(path) && statSync(path).size > 0, 'Missing/empty file: ' + name);
}
const html = readFileSync(resolve(dist, 'index.html'), 'utf8');
const js = readFileSync(resolve(dist, 'app.js'), 'utf8');
for (const name of required.slice(1)) assert.ok(html.includes(name), 'Missing HTML reference: ' + name);
const pdf = readFileSync(resolve(dist, 'Hareesh_Haridas_CV.pdf'));
assert.equal(pdf.subarray(0, 5).toString(), '%PDF-', 'CV is not a PDF');
assert.ok(html.includes('linkedin.com/in/hareeshharidas786/'), 'LinkedIn link missing');
assert.ok(html.includes('mailto:hareeshharidas747@gmail.com'), 'Contact email missing');
assert.ok(html.includes('not a live threat-intelligence feed'), 'Threat-map disclaimer missing');
assert.ok(js.includes('projects=') && js.includes('runCommand'), 'Portfolio functionality missing');
execFileSync(process.execPath, ['--check', resolve(dist,'app.js')], { stdio: 'inherit' });
console.log('Portfolio checks passed. Static deployment directory: dist/');

const articlePaths=[...js.matchAll(/"slug":"([a-z0-9-]+)"/g)].map(m=>m[1]);
assert.equal(articlePaths.length,6,'Expected six case studies');
assert.equal(new Set(articlePaths).size,6,'Case slugs must be unique');
for(const slug of articlePaths){
  const article=readFileSync(resolve(dist,'investigations',slug+'.html'),'utf8');
  assert.ok(article.includes('../style.css')&&article.includes('../case-articles.js')&&article.includes('../index.html#research'));
  assert.ok(article.includes('Detailed investigation notes')&&article.includes('Evidence assessment')&&article.includes('Outcome and evidence limitations'));
  assert.ok(!/\bSSRF\b|\bAGEIS\b|Storm-0940/i.test(article),'Excluded research present');
}
const macsync=readFileSync(resolve(dist,'investigations','macsync-stealer-threat-hunt.html'),'utf8');
assert.equal((macsync.match(/class="query-card"/g)||[]).length,15,'Expected 9 hunt queries and 6 draft detection filters');
assert.equal((macsync.match(/data-copy="/g)||[]).length,15,'Expected copy control per query');
assert.ok(!/\b(?:\d{1,3}\.){3}\d{1,3}\b|LM-[A-Z0-9]{6,}|\bi-[0-9a-f]{8,}\b|godaddy|pevrix\.com|machine628\.baby/i.test(macsync),'Private identifiers leaked');
execFileSync(process.execPath,['--check',resolve(dist,'case-articles.js')],{stdio:'inherit'});
console.log('Investigation archive checks passed: 6 articles, 15 query blocks.');
