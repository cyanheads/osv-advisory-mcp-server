/**
 * @fileoverview OSV response handling through the real HTTP and retry boundary.
 * @module tests/services/osv-http.test
 */
import { z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { createMockContext, runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, expect, it, vi } from 'vitest';
import { osvQueryPackage } from '@/mcp-server/tools/definitions/osv-query-package.tool.js';
import { initOsvApiService, OsvApiService } from '@/services/osv-api/osv-api-service.js';
import { getJson } from '@/services/osv-api/osv-http.js';
import { contentText } from '../helpers/markdown.js';

const pkg = { name: 'lodash', ecosystem: 'npm', version: '4.17.15' };

it.each(['network', 'timeout'])('retains %s metadata on retry exhaustion', async (kind) => {
  vi.useFakeTimers();
  initOsvApiService({ timeoutMs: 100 });
  const fetch = vi.fn((_url: string, init: RequestInit) => {
    if (kind === 'network') return Promise.reject(new TypeError('private'));
    return new Promise<Response>((_, reject) => {
      init.signal!.addEventListener('abort', () => reject(init.signal!.reason));
    });
  });
  vi.stubGlobal('fetch', fetch);
  const request = runToolContract(osvQueryPackage, pkg);
  await vi.advanceTimersByTimeAsync(5000);
  const reply = await request;
  expect(fetch).toHaveBeenCalledTimes(3);
  const classification =
    kind === 'network'
      ? { errorSource: 'FetchNetworkErrorWrapper', originalErrorName: 'TypeError' }
      : { errorSource: 'FetchTimeout' };
  expect(reply.structuredContent).toMatchObject({
    error: { data: { ...classification, retryAttempts: 3 } },
  });
  expect(contentText(reply)).toContain('failed after 3 attempts');
  expect(JSON.stringify(reply)).not.toContain('private');
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

it('keeps request URLs out of the network error chain logged on retry', async () => {
  vi.useFakeTimers();
  const fetch = vi.fn(async () => {
    throw new TypeError('Fetch failed for https://api.osv.dev/private-path?key=private-key');
  });
  vi.stubGlobal('fetch', fetch);
  const request = new OsvApiService().getVulnerability('OSV-1', createMockContext());
  const failure = request.catch((error: unknown) => error);
  await vi.advanceTimersByTimeAsync(5000);
  const error = await failure;
  expect(fetch).toHaveBeenCalledTimes(3);
  expect(error).toMatchObject({
    data: { errorSource: 'FetchNetworkErrorWrapper', originalErrorName: 'TypeError' },
  });
  for (let cause = error; cause instanceof Error; cause = cause.cause) {
    expect(cause.message).not.toContain('private-');
  }
});

it('replays a POST on 307 and drops its body on 303 under one deadline', async () => {
  const fetch = vi
    .fn<(url: string, init: RequestInit) => Promise<Response>>()
    .mockResolvedValueOnce(new Response(null, { status: 307, headers: { Location: '/next' } }))
    .mockResolvedValueOnce(new Response(null, { status: 303, headers: { Location: 'last' } }))
    .mockResolvedValueOnce(Response.json({}));
  vi.stubGlobal('fetch', fetch);
  await expect(
    new OsvApiService().queryPackage(pkg.name, pkg.ecosystem, pkg.version, createMockContext()),
  ).resolves.toMatchObject({ vulns: [] });
  const first = fetch.mock.calls[0]![1];
  expect(fetch.mock.calls[1]).toEqual([
    'https://api.osv.dev/next',
    expect.objectContaining({ method: 'POST', body: first.body, signal: first.signal }),
  ]);
  expect(fetch.mock.calls[2]).toEqual([
    'https://api.osv.dev/last',
    expect.objectContaining({ method: 'GET', signal: first.signal }),
  ]);
  expect(fetch.mock.calls[2]![1].body).toBeFalsy();
  expect(new Headers(fetch.mock.calls[2]![1].headers).has('content-type')).toBe(false);
});

it.each([
  ['file:///private', 'invalid_url', 1],
  ['/loop', 'too_many_redirects', 128],
] as const)('refuses redirect to %s', async (location, reason, count) => {
  const fetch = vi.fn(() =>
    Promise.resolve(new Response(null, { status: 308, headers: { location } })),
  );
  vi.stubGlobal('fetch', fetch);
  await expect(
    new OsvApiService().getVulnerability('OSV-1', createMockContext()),
  ).rejects.toMatchObject({ data: { reason } });
  expect(fetch).toHaveBeenCalledTimes(count);
});

it('keeps unexpected status data without the redirect path, query, or response body', async () => {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(
      new Response(null, { status: 302, headers: { Location: '/private?key=private' } }),
    )
    .mockResolvedValueOnce(new Response('private', { status: 403 }));
  vi.stubGlobal('fetch', fetch);
  const request = new OsvApiService().getVulnerability('OSV-1', createMockContext());
  await expect(request).rejects.toMatchObject({
    message: 'Fetch failed for https://api.osv.dev/…?…. Status: 403',
    data: { errorSource: 'FetchHttpError', status: 403, statusCode: 403 },
  });
  await expect(request).rejects.not.toHaveProperty('data.body');
  await expect(request).rejects.not.toHaveProperty('data.responseBody');
});

it('uses the advisory 404 status even with an empty body', async () => {
  const fetch = vi.fn(() => Promise.resolve(new Response(null, { status: 404 })));
  vi.stubGlobal('fetch', fetch);
  await expect(new OsvApiService().getVulnerability('OSV-1', createMockContext())).resolves.toEqual(
    { found: false, aliases: [] },
  );
  expect(fetch).toHaveBeenCalledTimes(1);
});

it.each([
  ['compact', '{"code":3,"message":"invalid cursor"}'],
  ['message only', '{"message":"invalid cursor"}'],
  ['padded', `{"code":3,"message":"invalid cursor"${' '.repeat(1100)}}`],
  ['overscan', `{"code":3,"message":"invalid cursor"${' '.repeat(20_000)}}`],
  [
    'late message',
    JSON.stringify({ details: ['private'.repeat(3000)], message: 'invalid cursor' }),
  ],
])('preserves cursor recovery for a %s 400', async (_, body) => {
  initOsvApiService({ maxQueryPages: 1 });
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ next_page_token: 'token' }))
    .mockImplementation(() => Promise.resolve(new Response(body, { status: 400 })));
  vi.stubGlobal('fetch', fetch);
  const first = await runToolContract(osvQueryPackage, pkg);
  const { nextCursor: cursor } = z
    .object({ nextCursor: z.string() })
    .parse(first.structuredContent);
  const result = await runToolContract(osvQueryPackage, { ...pkg, cursor });
  const hint =
    'Use the unchanged nextCursor with the same effective package query, or omit cursor to start over.';
  expect(result.structuredContent).toMatchObject({
    error: { data: { reason: 'invalid_cursor', recovery: { hint } } },
  });
  expect(contentText(result)).toContain(hint);
  expect(contentText(result)).toContain('invalid_cursor');
  expect(JSON.stringify(result)).not.toContain('private');
  expect(fetch).toHaveBeenCalledTimes(2);
});

it.each([
  ['numeric message', '{"code":3,"message":47}'],
  ['missing message', '{"code":3}'],
  ['empty message', '{"message":"  "}'],
  ['invalid code', '{"code":"3","message":"private"}'],
  ['invalid JSON', 'private'],
  ['null', 'null'],
])('returns one upstream failure for a 400 with %s', async (_, body) => {
  initOsvApiService();
  const fetch = vi.fn(() => Promise.resolve(new Response(body, { status: 400 })));
  vi.stubGlobal('fetch', fetch);
  const result = await runToolContract(osvQueryPackage, pkg);
  expect(result.structuredContent).toMatchObject({
    error: { code: JsonRpcErrorCode.ServiceUnavailable, data: { status: 400, retryable: false } },
  });
  expect(contentText(result)).toContain('malformed');
  expect(JSON.stringify(result)).not.toContain('private');
  expect(fetch).toHaveBeenCalledTimes(1);
});

it('does not replay a complete malformed success response', async () => {
  const fetch = vi.fn(() => Promise.resolve(new Response('private')));
  vi.stubGlobal('fetch', fetch);
  await expect(
    new OsvApiService().queryPackage(pkg.name, pkg.ecosystem, pkg.version, createMockContext()),
  ).rejects.toMatchObject({ code: JsonRpcErrorCode.ServiceUnavailable });
  expect(fetch).toHaveBeenCalledTimes(1);
});

it('never retries a 400 whose body stalls until the attempt deadline', async () => {
  vi.useFakeTimers();
  const fetch = vi.fn((_url: string, init: RequestInit) =>
    Promise.resolve(
      new Response(
        new ReadableStream({
          start(controller) {
            init.signal!.addEventListener('abort', () => controller.error(init.signal!.reason));
          },
        }),
        { status: 400 },
      ),
    ),
  );
  vi.stubGlobal('fetch', fetch);
  const request = new OsvApiService({ timeoutMs: 100 }).queryPackage(
    pkg.name,
    pkg.ecosystem,
    pkg.version,
    createMockContext(),
  );
  const assertion = expect(request).rejects.toMatchObject({
    code: JsonRpcErrorCode.Timeout,
    data: { status: 400, retryable: false },
  });
  await vi.advanceTimersByTimeAsync(5000);
  await assertion;
  expect(fetch).toHaveBeenCalledTimes(1);
});

it('cancels 404 bodies without reading them for getPackageVulnerability and queryBatch hydration', async () => {
  const pkgBody = { pulls: 0, cancelled: false };
  const batchBody = { pulls: 0, cancelled: false };
  const makeUnread404 = (state: { pulls: number; cancelled: boolean }) =>
    new Response(
      new ReadableStream(
        {
          pull() {
            state.pulls++;
          },
          cancel() {
            state.cancelled = true;
          },
        },
        { highWaterMark: 0 },
      ),
      { status: 404 },
    );
  const fetch = vi.fn((url: string | URL) => {
    const path = new URL(String(url)).pathname;
    if (path === '/v1/querybatch') {
      return Promise.resolve(Response.json({ results: [{ vulns: [{ id: 'GHSA-gone' }] }] }));
    }
    if (path === '/v1/vulns/GHSA-pkg-gone') return Promise.resolve(makeUnread404(pkgBody));
    if (path === '/v1/vulns/GHSA-gone') return Promise.resolve(makeUnread404(batchBody));
    return Promise.reject(new Error(`Unexpected request: ${path}`));
  });
  vi.stubGlobal('fetch', fetch);

  const service = new OsvApiService();
  const pkgResult = await service.getPackageVulnerability(
    'GHSA-pkg-gone',
    { name: 'lodash', ecosystem: 'npm', version: '4.17.15' },
    createMockContext(),
  );
  expect(pkgResult.advisory).toBeNull();
  expect(pkgBody).toEqual({ pulls: 0, cancelled: true });

  const [row] = await service.queryBatch([pkg], createMockContext());
  expect(row!.vulns).toEqual([]);
  expect(row!.error).toBeTruthy();
  expect(batchBody).toEqual({ pulls: 0, cancelled: true });
});

it('enforces the 16 KiB cap on opt-in 404 body reads and cancels oversized streams early', async () => {
  const prefix =
    '{"code":5,"message":"Vulnerability not found, but the following aliases were: GHSA-1"}';
  const exactPad = ' '.repeat(16 * 1024 - Buffer.byteLength(prefix));
  const exactBody = `${prefix.slice(0, -1)}${exactPad}}`;
  expect(Buffer.byteLength(exactBody)).toBe(16 * 1024);

  const overBody = `${prefix.slice(0, -1)}${exactPad} }`;
  expect(Buffer.byteLength(overBody)).toBe(16 * 1024 + 1);

  let multiChunkPulls = 0;
  let multiChunkCancelled = false;
  const multiChunkStream = () =>
    new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          multiChunkPulls++;
          if (multiChunkPulls <= 4) {
            controller.enqueue(new Uint8Array(10 * 1024).fill(0x20));
          } else {
            controller.close();
          }
        },
        cancel() {
          multiChunkCancelled = true;
        },
      },
      { highWaterMark: 0 },
    );

  const fetch = vi
    .fn()
    .mockResolvedValueOnce(new Response(exactBody, { status: 404 }))
    .mockResolvedValueOnce(new Response(overBody, { status: 404 }))
    .mockResolvedValueOnce(new Response(multiChunkStream(), { status: 404 }));
  vi.stubGlobal('fetch', fetch);

  const exact = await getJson('/v1/vulns/CVE-exact', 5000, createMockContext(), {
    readNotFoundBody: true,
  });
  expect(exact).toEqual({
    status: 404,
    data: {
      code: 5,
      message: 'Vulnerability not found, but the following aliases were: GHSA-1',
    },
  });

  const over = await getJson('/v1/vulns/CVE-over', 5000, createMockContext(), {
    readNotFoundBody: true,
  });
  expect(over).toEqual({ status: 404, data: null });

  const streamed = await getJson('/v1/vulns/CVE-stream', 5000, createMockContext(), {
    readNotFoundBody: true,
  });
  expect(streamed).toEqual({ status: 404, data: null });
  expect(multiChunkCancelled).toBe(true);
  expect(multiChunkPulls).toBe(2);
  expect(fetch).toHaveBeenCalledTimes(3);
});

it('caps stalled 404 body reads to the shorter of 2000ms and the attempt timeout without retrying or throwing Timeout', async () => {
  vi.useFakeTimers();
  let firstCancelled = false;
  let secondCancelled = false;
  let thirdErrored = false;
  const fetch = vi.fn((_url: string | URL, init?: RequestInit) => {
    const call = fetch.mock.calls.length;
    if (call === 1) {
      return Promise.resolve(
        new Response(
          new ReadableStream(
            {
              start() {},
              cancel() {
                firstCancelled = true;
              },
            },
            { highWaterMark: 0 },
          ),
          { status: 404 },
        ),
      );
    }
    if (call === 2) {
      return new Promise<Response>((resolve) => {
        setTimeout(() => {
          resolve(
            new Response(
              new ReadableStream(
                {
                  start() {},
                  cancel() {
                    secondCancelled = true;
                  },
                },
                { highWaterMark: 0 },
              ),
              { status: 404 },
            ),
          );
        }, 4500);
      });
    }
    return Promise.resolve(
      new Response(
        new ReadableStream(
          {
            start(controller) {
              init?.signal?.addEventListener('abort', () => {
                thirdErrored = true;
                controller.error(init.signal?.reason);
              });
            },
          },
          { highWaterMark: 0 },
        ),
        { status: 404 },
      ),
    );
  });
  vi.stubGlobal('fetch', fetch);

  // 2000ms read cap fires well before the 5000ms attempt timeout.
  const longTimeout = getJson('/v1/vulns/CVE-slow', 5000, createMockContext(), {
    readNotFoundBody: true,
  });
  await vi.advanceTimersByTimeAsync(2000);
  await expect(longTimeout).resolves.toEqual({ status: 404, data: null });
  expect(firstCancelled).toBe(true);
  expect(fetch).toHaveBeenCalledTimes(1);

  // Remaining attempt budget (500ms after a 4500ms header wait) fires before the 2000ms read cap.
  const lateHeaders = getJson('/v1/vulns/CVE-late', 5000, createMockContext(), {
    readNotFoundBody: true,
  });
  await vi.advanceTimersByTimeAsync(5000);
  await expect(lateHeaders).resolves.toEqual({ status: 404, data: null });
  expect(secondCancelled).toBe(true);
  expect(fetch).toHaveBeenCalledTimes(2);

  // Attempt abort that errors the underlying stream degrades to plain 404 instead of Timeout.
  const shortTimeout = getJson('/v1/vulns/CVE-short', 100, createMockContext(), {
    readNotFoundBody: true,
  });
  await vi.advanceTimersByTimeAsync(100);
  await expect(shortTimeout).resolves.toEqual({ status: 404, data: null });
  expect(thirdErrored).toBe(true);
  expect(fetch).toHaveBeenCalledTimes(3);
});

it('propagates caller cancellation immediately mid-404-body-read', async () => {
  const controller = new AbortController();
  let upstreamSignal: AbortSignal | undefined;
  let cancelled = false;
  let pulls = 0;
  let readingSecondChunk!: () => void;
  const midRead = new Promise<void>((resolve) => {
    readingSecondChunk = resolve;
  });
  const fetch = vi.fn((_url: string | URL, init?: RequestInit) => {
    upstreamSignal = init?.signal ?? undefined;
    return Promise.resolve(
      new Response(
        new ReadableStream<Uint8Array>(
          {
            pull(streamController) {
              pulls++;
              if (pulls === 1) {
                streamController.enqueue(new TextEncoder().encode('{"code":5,'));
                return;
              }
              readingSecondChunk();
            },
            cancel() {
              cancelled = true;
            },
          },
          { highWaterMark: 0 },
        ),
        { status: 404 },
      ),
    );
  });
  vi.stubGlobal('fetch', fetch);

  const pending = getJson(
    '/v1/vulns/CVE-abort',
    5000,
    createMockContext({ signal: controller.signal }),
    {
      readNotFoundBody: true,
    },
  );
  await midRead;
  const reason = new DOMException('Caller cancelled', 'AbortError');
  controller.abort(reason);
  await expect(pending).rejects.toBe(reason);
  expect(upstreamSignal?.aborted).toBe(true);
  expect(cancelled).toBe(true);
  expect(fetch).toHaveBeenCalledTimes(1);
});
