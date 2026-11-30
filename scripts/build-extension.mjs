import { build } from 'esbuild';
import { mkdir, copyFile } from 'node:fs/promises';
const out='apps/browser-extension/dist';await mkdir(out,{recursive:true});
await build({entryPoints:['apps/browser-extension/src/background.ts'],outdir:out,bundle:true,format:'esm',target:'chrome120'});
await build({entryPoints:['apps/browser-extension/src/content.ts'],outdir:out,bundle:true,format:'iife',target:'chrome120'});
for(const name of ['manifest.json','popup.html'])await copyFile(`apps/browser-extension/${name}`,`${out}/${name}`);
