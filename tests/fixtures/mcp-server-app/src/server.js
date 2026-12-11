import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { verifyAccessToken } from './auth.js';
import { registerTools } from './tools.js';

const app = express();
app.use(express.json({ limit: '1mb' }));

const auth = requireBearerAuth({ verifier: { verifyAccessToken } });

app.post('/mcp', auth, async (req, res) => {
  const server = new McpServer({ name: 'notes-mcp', version: '0.2.0' });
  registerTools(server);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on('close', () => transport.close());
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.listen(Number(process.env.PORT || 8787), '127.0.0.1');
