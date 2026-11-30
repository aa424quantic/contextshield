import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwind from '@tailwindcss/vite';
export default defineConfig({root:'apps/inspector-web',plugins:[react(),tailwind()],server:{host:'localhost',port:5174,strictPort:true},build:{outDir:'dist'}});
