/**
 * Minimal typed fetch client for the NetPulse REST API.
 *
 * The SPA is served from the same origin as the API in production (Vercel) and
 * proxied in dev (see vite.config.ts), so all requests are relative to
 * `/api/v1`. A bearer token is attached when present. Errors are normalised into
 * {@link ApiError} with the HTTP status and a human-readable message.
 */

const BASE = "/api/v1";
const TOKEN_KEY = "netpulse.token";

export class ApiError extends Error {
  readonly status: number;
  readonly detail: unknown;

  constructor(status: number, message: string, detail?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

export function getToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string | null): void {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage unavailable — token stays in memory only */
  }
}

function buildQuery(params?: Record<string, unknown>): string {
  if (!params) return "";
  const usp = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) value.forEach((v) => usp.append(key, String(v)));
    else usp.set(key, String(value));
  }
  const qs = usp.toString();
  return qs ? `?${qs}` : "";
}

async function request<T>(
  method: string,
  path: string,
  options: { body?: unknown; params?: Record<string, unknown> } = {},
): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  let body: BodyInit | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }

  let resp: Response;
  try {
    resp = await fetch(`${BASE}${path}${buildQuery(options.params)}`, {
      method,
      headers,
      body,
    });
  } catch {
    throw new ApiError(0, "Network error — the API is unreachable.");
  }

  if (resp.status === 204) return undefined as T;

  const text = await resp.text();
  const data = text ? safeParse(text) : undefined;

  if (!resp.ok) {
    const message = extractMessage(data) ?? `Request failed (${resp.status})`;
    throw new ApiError(resp.status, message, data);
  }
  return data as T;
}

function safeParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function extractMessage(data: unknown): string | null {
  if (data && typeof data === "object") {
    const obj = data as Record<string, unknown>;
    for (const key of ["detail", "message", "error"]) {
      const v = obj[key];
      if (typeof v === "string") return v;
      if (Array.isArray(v) && v.length) return String(v[0]);
    }
  }
  return null;
}

export const api = {
  get: <T>(path: string, params?: Record<string, unknown>) =>
    request<T>("GET", path, { params }),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, { body }),
  put: <T>(path: string, body?: unknown) => request<T>("PUT", path, { body }),
  patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, { body }),
  del: <T>(path: string) => request<T>("DELETE", path),
};

export interface Paginated<T> {
  items: T[];
  meta: {
    total: number;
    page: number;
    page_size: number;
    total_pages: number;
  };
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in?: number;
  user?: Record<string, unknown>;
}