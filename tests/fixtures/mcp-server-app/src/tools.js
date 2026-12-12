import fs from 'node:fs/promises';
import path from 'node:path';
import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import { z } from 'zod';
import { requireUser } from './auth.js';
import { listNotes, getNote, allNotes } from './store.js';

const run = promisify(exec);
const ATTACH_DIR = path.resolve('data/attachments');
const TEMPLATE_DIR = path.resolve('data/templates');

const text = (value) => ({ content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value) }] });

export function registerTools(server) {
  server.registerTool('list_notes', { description: 'List your notes', inputSchema: {} }, async (_args, extra) => {
    const userId = requireUser(extra);
    return text(listNotes(userId).map((n) => ({ id: n.id, title: n.title })));
  });

  server.registerTool('get_note', { description: 'Read one of your notes', inputSchema: { id: z.string().uuid() } }, async ({ id }, extra) => {
    const userId = requireUser(extra);
    const note = getNote(id);
    if (!note || note.ownerId !== userId) return text('not found');
    return text(note);
  });

  server.registerTool('export_all_notes', { description: 'Export notes as JSON', inputSchema: {} }, async () => {
    return text(allNotes());
  });

  server.registerTool('read_attachment', { description: 'Read an attachment', inputSchema: { name: z.string() } }, async ({ name }, extra) => {
    const userId = requireUser(extra);
    const data = await fs.readFile(path.join(ATTACH_DIR, userId, name), 'utf8');
    return text(data);
  });

  server.registerTool('read_template', { description: 'Read a note template', inputSchema: { name: z.string().max(64) } }, async ({ name }, extra) => {
    requireUser(extra);
    const file = path.resolve(TEMPLATE_DIR, name);
    if (!file.startsWith(TEMPLATE_DIR + path.sep)) return text('invalid template');
    return text(await fs.readFile(file, 'utf8'));
  });

  server.registerTool('render_report', { description: 'Render a usage report', inputSchema: { format: z.string() } }, async ({ format }, extra) => {
    const userId = requireUser(extra);
    const { stdout } = await run(`notes-report --user ${userId} --format ${format}`);
    return text(stdout);
  });

  server.registerTool('word_count', { description: 'Count words in text', inputSchema: { body: z.string().max(100000) } }, async ({ body }, extra) => {
    requireUser(extra);
    return text(String(body.trim().split(/\s+/).filter(Boolean).length));
  });

  server.registerTool('server_info', { description: 'Show server diagnostics', inputSchema: {} }, async (_args, extra) => {
    requireUser(extra);
    return text({ node: process.version, uptime: process.uptime(), env: { ...process.env } });
  });
}
