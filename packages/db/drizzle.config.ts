import { defineConfig } from 'drizzle-kit';

// Schema generation is offline. Only the guarded migration CLI connects to a database.
export default defineConfig({
  out: './drizzle',
  schema: './src/schema.ts',
  dialect: 'postgresql',
});
