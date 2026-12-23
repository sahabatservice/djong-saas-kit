import { checkPlanQuota, getWorkspacePlanUsage } from './billing.js';

const MCP_PROTOCOL_VERSION = '2024-11-05';

const TOOLS = [
  {
    name: 'workspace_stats',
    description:
      'Returns tenant workspace summary statistics including member count, active API keys, subscription plan, and total audit events.',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceId: {
          type: 'string',
          description: 'Target workspace UUID.',
        },
      },
      required: ['workspaceId'],
    },
  },
  {
    name: 'audit_log_query',
    description:
      'Queries recent audit log entries for a workspace with optional action filtering and result limit.',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceId: {
          type: 'string',
          description: 'Target workspace UUID.',
        },
        limit: {
          type: 'integer',
          description: 'Maximum number of audit records to return (1-200).',
          default: 20,
        },
        action: {
          type: 'string',
          description: 'Optional exact action filter (e.g. api_key.created).',
        },
      },
      required: ['workspaceId'],
    },
  },
  {
    name: 'plan_check',
    description:
      'Checks the current subscription plan, resource limits, usage, and remaining quota for a workspace.',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceId: {
          type: 'string',
          description: 'Target workspace UUID.',
        },
        resource: {
          type: 'string',
          enum: ['members', 'apiKeys'],
          description: 'Optional resource type to verify quota availability.',
        },
      },
      required: ['workspaceId'],
    },
  },
];

/**
 * Builds a JSON-RPC 2.0 success response object.
 *
 * @param {string|number|null} id - Request identifier echoed in the response.
 * @param {*} result - Result payload for the completed method call.
 * @returns {{ jsonrpc: '2.0', id: string|number|null, result: * }} Formatted JSON-RPC response.
 */
function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id: id ?? null, result };
}

/**
 * Builds a JSON-RPC 2.0 error response object.
 *
 * @param {string|number|null} id - Request identifier echoed in the response.
 * @param {number} code - Standard or application-defined JSON-RPC error code.
 * @param {string} message - Human-readable error description.
 * @param {*} [data] - Optional additional error details.
 * @returns {{ jsonrpc: '2.0', id: string|number|null, error: { code: number, message: string, data?: * } }} Formatted JSON-RPC error response.
 */
function jsonRpcError(id, code, message, data = undefined) {
  const error = { code, message };
  if (data !== undefined) {
    error.data = data;
  }
  return { jsonrpc: '2.0', id: id ?? null, error };
}

/**
 * Processes an incoming MCP JSON-RPC 2.0 request against the SaaS database.
 * Supports `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call`.
 *
 * @param {object} params - Handler input parameters.
 * @param {object} params.db - Database instance returned by `createDatabase`.
 * @param {object} params.body - Parsed JSON-RPC 2.0 request payload.
 * @returns {{ statusCode: number, payload: object|null }} HTTP status code and JSON-RPC response payload (or `null` for notifications).
 */
export function handleMcpRequest({ db, body }) {
  if (!body || typeof body !== 'object' || body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
    return {
      statusCode: 400,
      payload: jsonRpcError(body?.id, -32600, 'Invalid JSON-RPC 2.0 request.'),
    };
  }

  const { id, method, params = {} } = body;

  if (method === 'initialize') {
    return {
      statusCode: 200,
      payload: jsonRpcResult(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: 'djong-saas-kit',
          version: '0.1.0',
        },
      }),
    };
  }

  if (method === 'notifications/initialized') {
    return { statusCode: 202, payload: null };
  }

  if (method === 'ping') {
    return { statusCode: 200, payload: jsonRpcResult(id, {}) };
  }

  if (method === 'tools/list') {
    return {
      statusCode: 200,
      payload: jsonRpcResult(id, { tools: TOOLS }),
    };
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const args = params?.arguments || {};

    if (!toolName || typeof toolName !== 'string') {
      return {
        statusCode: 200,
        payload: jsonRpcError(id, -32602, 'Missing required parameter: name.'),
      };
    }

    const workspaceId = args.workspaceId;
    if (!workspaceId || typeof workspaceId !== 'string') {
      return {
        statusCode: 200,
        payload: jsonRpcError(id, -32602, 'Missing required argument: workspaceId.'),
      };
    }

    const workspace = db.getWorkspaceById(workspaceId);
    if (!workspace) {
      return {
        statusCode: 200,
        payload: jsonRpcResult(id, {
          isError: true,
          content: [{ type: 'text', text: `Workspace not found: ${workspaceId}` }],
        }),
      };
    }

    if (toolName === 'workspace_stats') {
      const summary = getWorkspacePlanUsage(db, workspaceId);
      const data = {
        workspace: {
          id: workspace.id,
          name: workspace.name,
          slug: workspace.slug,
          createdAt: workspace.created_at,
        },
        plan: summary.plan,
        subscriptionStatus: summary.status,
        counts: summary.usage,
        limits: summary.limits,
      };
      return {
        statusCode: 200,
        payload: jsonRpcResult(id, {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        }),
      };
    }

    if (toolName === 'audit_log_query') {
      const logs = db.listAuditLogs({
        workspaceId,
        limit: args.limit ?? 20,
        action: args.action || null,
      });
      const data = { workspaceId, count: logs.length, logs };
      return {
        statusCode: 200,
        payload: jsonRpcResult(id, {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        }),
      };
    }

    if (toolName === 'plan_check') {
      const data = args.resource
        ? checkPlanQuota(db, workspaceId, args.resource)
        : { allowed: true, ...getWorkspacePlanUsage(db, workspaceId) };
      return {
        statusCode: 200,
        payload: jsonRpcResult(id, {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        }),
      };
    }

    return {
      statusCode: 200,
      payload: jsonRpcError(id, -32601, `Unknown MCP tool: ${toolName}`),
    };
  }

  return {
    statusCode: 200,
    payload: jsonRpcError(id, -32601, `Method not found: ${method}`),
  };
}
