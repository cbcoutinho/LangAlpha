import { useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { Link2, Unlink, Loader2, AlertCircle, CheckCircle2 } from 'lucide-react';
import { useToast } from '@/components/ui/use-toast';
import {
  listMCPServers,
  initiateMCPOAuth,
  disconnectMCPServer,
  type MCPServerSummary,
} from '@/pages/Dashboard/utils/api';

const MCP_QUERY_KEY = ['mcp', 'servers'] as const;

export default function MCPSettings() {
  const qc = useQueryClient();
  const { toast } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const [busy, setBusy] = useState<string | null>(null);

  const { data, isLoading, error } = useQuery({
    queryKey: MCP_QUERY_KEY,
    queryFn: listMCPServers,
    staleTime: 30_000,
  });

  // Surface callback status from the Cognito redirect (?status=connected|error)
  useEffect(() => {
    const status = searchParams.get('status');
    const server = searchParams.get('server');
    const err = searchParams.get('error');
    if (!status) return;

    if (status === 'connected' && server) {
      toast({ title: `Connected to ${server}` });
      qc.invalidateQueries({ queryKey: MCP_QUERY_KEY });
    } else if (status === 'error') {
      toast({
        title: 'Connection failed',
        description: err || 'OAuth flow did not complete.',
        variant: 'destructive',
      });
    }

    const next = new URLSearchParams(searchParams);
    next.delete('status');
    next.delete('server');
    next.delete('error');
    setSearchParams(next, { replace: true });
  }, [searchParams, setSearchParams, toast, qc]);

  const handleConnect = async (name: string) => {
    setBusy(name);
    try {
      const { authorize_url } = await initiateMCPOAuth(name);
      window.location.href = authorize_url;
    } catch (e) {
      const msg = (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail
        || 'Failed to start OAuth flow.';
      toast({ title: 'Connect failed', description: msg, variant: 'destructive' });
      setBusy(null);
    }
  };

  const handleDisconnect = async (name: string) => {
    setBusy(name);
    try {
      await disconnectMCPServer(name);
      await qc.invalidateQueries({ queryKey: MCP_QUERY_KEY });
      toast({ title: `Disconnected from ${name}` });
    } catch {
      toast({ title: 'Disconnect failed', variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="max-w-3xl mx-auto px-6 py-8" data-testid="mcp-settings-root">
      <header className="mb-6">
        <h1 className="text-xl font-semibold" style={{ color: 'var(--color-text-primary)' }}>
          MCP Servers
        </h1>
        <p className="text-sm mt-1" style={{ color: 'var(--color-text-tertiary)' }}>
          Connect OAuth-protected MCP servers so the agent can call them on your behalf.
        </p>
      </header>

      {isLoading && (
        <div
          className="flex items-center gap-2 text-sm"
          style={{ color: 'var(--color-text-tertiary)' }}
          data-testid="mcp-loading"
        >
          <Loader2 className="h-4 w-4 animate-spin" />
          Loading…
        </div>
      )}

      {error && (
        <div
          className="flex items-start gap-2 rounded-md px-3 py-2 text-sm"
          style={{ backgroundColor: 'var(--color-loss-soft)', color: 'var(--color-loss)' }}
          data-testid="mcp-error"
        >
          <AlertCircle className="h-4 w-4 mt-0.5" />
          Failed to load MCP servers.
        </div>
      )}

      {data && data.servers.length === 0 && (
        <p className="text-sm" style={{ color: 'var(--color-text-tertiary)' }} data-testid="mcp-empty">
          No OAuth-gated MCP servers are configured.
        </p>
      )}

      <div className="flex flex-col gap-3">
        {data?.servers.map((server) => (
          <ServerCard
            key={server.name}
            server={server}
            busy={busy === server.name}
            onConnect={() => handleConnect(server.name)}
            onDisconnect={() => handleDisconnect(server.name)}
          />
        ))}
      </div>
    </div>
  );
}

function ServerCard({
  server,
  busy,
  onConnect,
  onDisconnect,
}: {
  server: MCPServerSummary;
  busy: boolean;
  onConnect: () => void;
  onDisconnect: () => void;
}) {
  const borderColor = server.connected
    ? 'var(--color-success-soft)'
    : 'var(--color-border-muted)';

  return (
    <div
      className="rounded-lg px-4 py-3"
      style={{ backgroundColor: 'var(--color-bg-card)', border: `1px solid ${borderColor}` }}
      data-testid={`mcp-server-${server.name}`}
    >
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-3 min-w-0">
          <div
            className="h-8 w-8 rounded-md flex items-center justify-center shrink-0"
            style={{
              backgroundColor: server.connected
                ? 'var(--color-success-soft)'
                : 'var(--color-accent-soft)',
            }}
          >
            {server.connected ? (
              <CheckCircle2 className="h-4 w-4" style={{ color: 'var(--color-success)' }} />
            ) : (
              <Link2 className="h-4 w-4" style={{ color: 'var(--color-accent-primary)' }} />
            )}
          </div>
          <div className="min-w-0">
            <div className="text-sm font-medium truncate" style={{ color: 'var(--color-text-primary)' }}>
              {server.name}
            </div>
            <div className="text-xs truncate" style={{ color: 'var(--color-text-tertiary)' }}>
              {server.connected && server.email ? server.email : server.description}
            </div>
            {server.scopes.length > 0 && (
              <div className="flex flex-wrap gap-1 mt-1">
                {server.scopes.map((s) => (
                  <span
                    key={s}
                    className="inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-mono"
                    style={{
                      backgroundColor: 'var(--color-bg-muted)',
                      color: 'var(--color-text-tertiary)',
                    }}
                  >
                    {s}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
        <div className="shrink-0">
          {server.connected ? (
            <button
              onClick={onDisconnect}
              disabled={busy}
              data-testid={`mcp-disconnect-${server.name}`}
              className="text-xs px-3 py-1.5 rounded-md inline-flex items-center gap-1.5"
              style={{
                border: '1px solid var(--color-border-muted)',
                color: 'var(--color-text-secondary)',
                opacity: busy ? 0.6 : 1,
              }}
            >
              {busy ? <Loader2 className="h-3 w-3 animate-spin" /> : <Unlink className="h-3 w-3" />}
              Disconnect
            </button>
          ) : (
            <button
              onClick={onConnect}
              disabled={busy}
              data-testid={`mcp-connect-${server.name}`}
              className="text-xs px-3 py-1.5 rounded-md inline-flex items-center gap-1.5 text-white"
              style={{
                backgroundColor: busy
                  ? 'var(--color-accent-disabled)'
                  : 'var(--color-accent-primary)',
              }}
            >
              {busy ? <Loader2 className="h-3 w-3 animate-spin" /> : <Link2 className="h-3 w-3" />}
              Connect
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
