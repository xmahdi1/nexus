import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';

// Use the existing browser tooling to resize the supplied artwork, without
// changing its colors or proportions. The renderer has no network access.
const require = createRequire(new URL('../nexus-vue/package.json', import.meta.url));
const { chromium } = require('playwright');
const output = new URL('../nexus-vue/public/icons/', import.meta.url);
const source = readFileSync(new URL('../nexus-vue/public/logo-white.png', import.meta.url));
const icons = [
  { name: 'icon.png', size: 512, inset: 0 },
  { name: 'icon-192.png', size: 192, inset: 0 },
  { name: 'icon-512.png', size: 512, inset: 0 },
  { name: 'icon-maskable-512.png', size: 512, inset: 32 },
  { name: 'apple-touch-icon.png', size: 180, inset: 0 },
  { name: 'favicon-32.png', size: 32, inset: 0 },
];
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.NEXUS_BROWSER_EXECUTABLE || undefined,
  chromiumSandbox: process.env.NEXUS_BROWSER_SANDBOX !== 'false',
});
try {
  const context = await browser.newContext({ offline: true, serviceWorkers: 'block' });
  const page = await context.newPage();
  const rendered = await page.evaluate(
    async ({ source, icons }) => {
      const image = new Image();
      image.src = 'data:image/png;base64,' + source;
      await image.decode();
      return icons.map(({ name, size, inset }) => {
        const canvas = document.createElement('canvas');
        canvas.width = canvas.height = size;
        const drawing = canvas.getContext('2d');
        drawing.fillStyle = '#fff';
        drawing.fillRect(0, 0, size, size);
        drawing.imageSmoothingQuality = 'high';
        const scale = (size - inset * 2) / Math.max(image.naturalWidth, image.naturalHeight);
        const width = image.naturalWidth * scale;
        const height = image.naturalHeight * scale;
        drawing.drawImage(image, (size - width) / 2, (size - height) / 2, width, height);
        return { name, data: canvas.toDataURL('image/png').split(',')[1] };
      });
    },
    { source: source.toString('base64'), icons },
  );
  mkdirSync(output, { recursive: true });
  for (const { name, data } of rendered) {
    writeFileSync(new URL(name, output), Buffer.from(data, 'base64'));
    console.log('Generated icons/' + name);
  }
} finally {
  await browser.close();
}
