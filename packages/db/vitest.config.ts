import { defineConfig } from 'vitest/config';

// Creating and dropping a test database can take longer than the default 10 seconds on a busy machine.
export default defineConfig({ test: { hookTimeout: 60_000 } });
