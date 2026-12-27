import '../dist/sigmaforge/engine.js';
import {readFileSync,writeFileSync,readdirSync} from 'node:fs';
import {strict as assert} from 'node:assert';
const E=globalThis.SigmaForge, read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
const fixtures=JSON.parse(read('sigmaforge/tests/fixtures.json'));
const rules=fixtures.map(f=>({...f,rule:E.parse(read('sigmaforge/rules/'+f.slug+'.yml'))}));
assert.equal(readdirSync(new URL('../sigmaforge/rules/',import.meta.url)).filter(x=>x.endsWith('.yml')).length,rules.length,'Rule/fixture count mismatch');
assert.equal(new Set(rules.map(x=>x.rule.id)).size,rules.length,'Duplicate rule ID');
assert.equal(new Set(rules.map(x=>x.slug)).size,rules.length,'Duplicate slug');
let tests=0,conversions=0;
for(const item of rules){
 const r=item.rule;
 assert.ok(r.tags.includes('attack.'+item.technique.toLowerCase()), 'MITRE metadata mismatch '+item.slug);
 const results=E.runCases(r,item.cases);
 assert.ok(results.every(x=>x.pass), 'Fixture failed: '+item.slug);
 tests+=results.length;
 for(const p of E.platforms){try {const x=E.convert(r,p);assert.ok(x.query&&x.notes);conversions++;}catch(e){if(!/only maps|not implemented|Unmapped field/.test(e.message))throw e;}}
 assert.deepEqual(JSON.parse(JSON.stringify(E.parse(E.dump(r)))),JSON.parse(JSON.stringify(r)), 'YAML round-trip mismatch');
}
const generated='/* Generated from sigmaforge/rules and fixtures. Run npm script or node scripts/build-sigmaforge.mjs. */\nwindow.SIGMAFORGE_DATA = '+JSON.stringify({rules,version:'0.1.0',tests,conversions},null,2)+';\n';
const target=new URL('../dist/sigmaforge/data.js',import.meta.url);
if(process.argv.includes('--check'))assert.equal(readFileSync(target,'utf8'),generated,'Generated data is stale; run node scripts/build-sigmaforge.mjs');
else writeFileSync(target,generated);
console.log('SigmaForge: '+rules.length+' rules, '+tests+' synthetic assertions passed, '+conversions+' candidate query outputs generated.');
