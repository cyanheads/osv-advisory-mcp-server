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
  await expect(
    new OsvApiService().getVulnerability('OSV-1', createMockContext()),
  ).resolves.toBeNull();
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
