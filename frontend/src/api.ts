export interface Identity {
  username: string;
  role: "admin" | "researcher" | "viewer";
  csrf_token: string;
}

export interface Health {
  status: "ready";
  components: Array<{ id: string; status: "ready" }>;
  checked_at: string;
  last_audited_check_at: string | null;
}

export class ApiError extends Error {
  constructor(readonly status: number) {
    super(`HTTP ${status}`);
  }
}

const SESSION_ENDED = "agentscope:session-ended";

export function onSessionEnd(listener: () => void): () => void {
  window.addEventListener(SESSION_ENDED, listener);
  return () => window.removeEventListener(SESSION_ENDED, listener);
}

export function failed(response: Response): ApiError {
  // Every 401 except a rejected login means the session is over, whichever page asked.
  if (response.status === 401) window.dispatchEvent(new Event(SESSION_ENDED));
  return new ApiError(response.status);
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(`/api/v1${path}`, { ...options, credentials: "same-origin", cache: "no-store" });
  if (!response.ok) throw path === "/auth/login" ? new ApiError(response.status) : failed(response);
  return response.status === 204 ? undefined as T : response.json();
}
