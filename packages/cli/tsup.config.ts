import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm'],
  target: 'node20',
  noExternal: ['@quantafeed/core'],
  sourcemap: true,
  clean: true,
});
