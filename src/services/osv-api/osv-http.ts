/**
 * @fileoverview OSV transport for advisory reads and idempotent query POSTs.
 * @module services/osv-api/osv-http
 */
import { type Context, z } from '@cyanheads/mcp-ts-core';
import {
  McpError,
  serviceUnavailable,
  timeout,
  validationError,
} from '@cyanheads/mcp-ts-core/errors';
import { createHistogram, httpErrorFromResponse, withRetry } from '@cyanheads/mcp-ts-core/utils';

const Rejection = z.object({ code: z.int().optional(), message: z.string().trim().min(1) });
const MAX_REDIRECTS = 127;
const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const OSV_HOST = 'api.osv.dev';
const NOT_FOUND_BODY_MAX_BYTES = 16 * 1024;
const NOT_FOUND_BODY_TIMEOUT_MS = 2_000;
const requestDuration = createHistogram(
  'http.client.request.duration',
  'Duration of outbound HTTP requests',
  's',
);

async function safeCancel(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<void> {
  try {
    await reader.cancel();
  } catch {
    // Best-effort stream teardown for degraded 404 body reads.
  }
}

/**
 * Read an HTTP 404 response body within a strict byte and time cap.
 * Oversized, empty, stalled, or errored streams cancel and return null so
 * callers degrade to a plain 404; caller cancellation still propagates.
 */
async function readNotFoundBodyText(
  response: Response,
  timeoutMs: number,
  callerSignal: AbortSignal,
  attemptSignal: AbortSignal,
): Promise<string | null> {
  callerSignal.throwIfAborted();
  const { body } = response;
  if (!body) return null;

  const readController = new AbortController();
  const readTimer = setTimeout(
    () => readController.abort(),
    Math.min(NOT_FOUND_BODY_TIMEOUT_MS, timeoutMs),
  );
  const readSignal = AbortSignal.any([attemptSignal, readController.signal]);
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let cancelled: Promise<void> | undefined;
  const cancelStream = () => {
    cancelled ??= safeCancel(reader);
  };
  readSignal.addEventListener('abort', cancelStream, { once: true });

  try {
    if (readSignal.aborted) {
      cancelStream();
      callerSignal.throwIfAborted();
      return null;
    }
    let totalBytes = 0;
    let text = '';
    while (true) {
      const { done, value } = await reader.read();
      if (readSignal.aborted) {
        callerSignal.throwIfAborted();
        return null;
      }
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > NOT_FOUND_BODY_MAX_BYTES) {
        cancelStream();
        return null;
      }
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    return text.length > 0 ? text : null;
  } catch {
    callerSignal.throwIfAborted();
    cancelStream();
    return null;
  } finally {
    clearTimeout(readTimer);
    readSignal.removeEventListener('abort', cancelStream);
    if (cancelled) await cancelled;
    reader.releaseLock();
  }
}

/**
 * Match fetchWithTimeout's hop policy for OSV's two request shapes. That helper
 * throws even on expected 400s and keeps only a diagnostic excerpt of the body.
 */
async function fetchOsv(path: string, body: string | undefined, signal: AbortSignal) {
  let url = `https://${OSV_HOST}${path}`;
  for (let hops = 0; ; hops++) {
    signal.throwIfAborted();
    const response = await fetch(url, {
      signal,
      redirect: 'manual',
      ...(body === undefined
        ? { method: 'GET', headers: { Accept: 'application/json' } }
        : {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body,
          }),
    });
    const location = REDIRECTS.has(response.status) && response.headers.get('location');
    if (!location) return { response, url };
    await response.body?.cancel();
    if (hops === MAX_REDIRECTS) {
      throw validationError('Too many OSV redirects.', {
        reason: 'too_many_redirects',
        maxRedirects: MAX_REDIRECTS,
        recovery: { hint: 'Request the final URL directly instead of following more redirects.' },
      });
    }
    const next = new URL(location, url);
    if (next.protocol !== 'https:' && next.protocol !== 'http:') {
      throw validationError('Only HTTP and HTTPS URLs are allowed.', {
        reason: 'invalid_url',
        recovery: { hint: 'Pass an absolute http:// or https:// URL.' },
      });
    }
    url = next.href;
    if (response.status !== 307 && response.status !== 308) body = undefined;
  }
}

const rejected = { status: 400, retryable: false };

function malformedRejection() {
  return serviceUnavailable('OSV API returned a malformed HTTP 400 response.', { ...rejected });
}

async function requestJson(
  path: string,
  body: string | undefined,
  timeoutMs: number,
  ctx: Context,
  readNotFoundBody = false,
) {
  const { status, text } = await withRetry(
    async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      const signal = AbortSignal.any([ctx.signal, controller.signal]);
      const startedMs = performance.now();
      let status: number | undefined;
      let headersMs: number | undefined;
      let rejection = false;
      try {
        const { response, url } = await fetchOsv(path, body, signal);
        status = response.status;
        // Match fetchWithTimeout's metric boundary before successful body consumption.
        if (response.ok) headersMs = performance.now();
        rejection = body !== undefined && status === 400;
        if (body === undefined && status === 404) {
          if (!readNotFoundBody) {
            await response.body?.cancel();
            return { status, text: null };
          }
          const text = await readNotFoundBodyText(response, timeoutMs, ctx.signal, signal);
          return { status, text };
        }
        if (!response.ok && !rejection) {
          await response.body?.cancel();
          const mapped = await httpErrorFromResponse(response, { captureBody: false });
          const target = new URL(url);
          const redacted = `${target.origin}${target.pathname === '/' ? '' : '/…'}${target.search ? '?…' : ''}`;
          throw new McpError(mapped.code, `Fetch failed for ${redacted}. Status: ${status}`, {
            ...mapped.data,
            statusText: response.statusText,
            errorSource: 'FetchHttpError',
          });
        }
        const text = await response.text();
        signal.throwIfAborted();
        return { status, text };
      } catch (error) {
        ctx.signal.throwIfAborted();
        if (error instanceof McpError) throw error;
        if (controller.signal.aborted) {
          throw timeout(`OSV request timed out after ${timeoutMs}ms.`, {
            errorSource: 'FetchTimeout',
            ...(rejection ? rejected : {}),
          });
        }
        if (rejection) throw malformedRejection();
        // Retry logs include the entire cause chain. Runtime errors can quote the request URL.
        throw serviceUnavailable('Network failure while contacting OSV.', {
          errorSource: 'FetchNetworkErrorWrapper',
          originalErrorName: error instanceof Error ? error.name : 'UnknownError',
        });
      } finally {
        clearTimeout(timer);
        requestDuration.record(((headersMs ?? performance.now()) - startedMs) / 1000, {
          'http.request.method': body === undefined ? 'GET' : 'POST',
          'server.address': OSV_HOST,
          ...(status === undefined ? {} : { 'http.response.status_code': status }),
        });
      }
    },
    {
      operation: 'OsvApiService.requestJson',
      context: ctx,
      baseDelayMs: 500,
      maxRetries: 2,
      signal: ctx.signal,
    },
  );
  ctx.signal.throwIfAborted();
  try {
    const data: unknown = text === null ? null : JSON.parse(text);
    return { status, data };
  } catch {
    // A JSON SyntaxError may quote the private response in its message.
    if (status === 404) return { status, data: null };
    if (status === 400) throw malformedRejection();
    throw serviceUnavailable('OSV API returned malformed JSON.', { status, retryable: false });
  }
}

/** Validate the complete rejection before a query can interpret its message. */
export async function postJson(
  path: string,
  body: object,
  timeoutMs: number,
  ctx: Context,
): Promise<{ status: 200; data: unknown } | { status: 400; data: z.infer<typeof Rejection> }> {
  const { status, data } = await requestJson(path, JSON.stringify(body), timeoutMs, ctx);
  if (status === 400) {
    const parsed = Rejection.safeParse(data);
    if (!parsed.success) throw malformedRejection();
    return { status, data: parsed.data };
  }
  if (status !== 200) throw serviceUnavailable(`OSV API returned HTTP ${status}.`, { status });
  return { status, data };
}

/** Options controlling GET response handling in {@link getJson}. */
export interface GetJsonOptions {
  /** Read and JSON-parse an HTTP 404 body under strict byte and time caps instead of cancelling it. */
  readNotFoundBody?: boolean;
}

/**
 * Fetch JSON over GET. Missing advisories (HTTP 404) cancel the response body
 * by default; opt into `readNotFoundBody` only when the caller interprets 404 payloads.
 */
export function getJson(path: string, timeoutMs: number, ctx: Context, options?: GetJsonOptions) {
  return requestJson(path, undefined, timeoutMs, ctx, options?.readNotFoundBody ?? false);
}
