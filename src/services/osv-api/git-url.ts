/**
 * @fileoverview Linear-time GIT repository URL wire normalization, canonical repo comparison,
 * and case-variant target derivation for OSV.dev `GIT` queries.
 * @module services/osv-api/git-url
 */

function isAsciiUpper(code: number): boolean {
  return code >= 65 && code <= 90;
}

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isSchemeChar(code: number): boolean {
  return (
    isAsciiLetter(code) ||
    (code >= 48 && code <= 57) ||
    code === 43 || // '+'
    code === 45 || // '-'
    code === 46 // '.'
  );
}

function hasAsciiUpperRange(value: string, start: number, end: number): boolean {
  for (let i = start; i < end; i++) {
    if (isAsciiUpper(value.charCodeAt(i))) return true;
  }
  return false;
}

/** True when `[start, end)` contains a dot strictly inside and no ASCII control/space bytes. */
function hasInteriorDot(value: string, start: number, end: number): boolean {
  let sawDot = false;
  for (let i = start; i < end; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x20) return false;
    if (code === 46 && i > start && i < end - 1) sawDot = true;
  }
  return sawDot;
}

/** True when `value.slice(start, start + 4)` is `.git` in any ASCII case. */
function isDotGit(value: string, start: number): boolean {
  if (value.charCodeAt(start) !== 46) return false;
  const g = value.charCodeAt(start + 1);
  const i = value.charCodeAt(start + 2);
  const t = value.charCodeAt(start + 3);
  return (g === 71 || g === 103) && (i === 73 || i === 105) && (t === 84 || t === 116);
}

/** True when `value.slice(start, start + 4)` is `.git` with at least one uppercase letter. */
function isMixedOrUpperDotGit(value: string, start: number): boolean {
  if (!isDotGit(value, start)) return false;
  return (
    value.charCodeAt(start + 1) === 71 ||
    value.charCodeAt(start + 2) === 73 ||
    value.charCodeAt(start + 3) === 84
  );
}

/**
 * Strip trailing `/` runs and at most one trailing `.git` (case-insensitive, only when preceded
 * by a non-`/` path character) within `[pathStart, pathEnd)`. Returns `pathStart` when pathless.
 */
function stripTrailingSlashAndDotGit(value: string, pathStart: number, pathEnd: number): number {
  let end = pathEnd;
  while (end > pathStart && value.charCodeAt(end - 1) === 47) end--;
  if (end <= pathStart) return pathStart;
  if (end - pathStart >= 5 && value.charCodeAt(end - 5) !== 47 && isDotGit(value, end - 4)) {
    end -= 4;
  }
  return end;
}

interface ParsedGitUrl {
  hostEnd: number;
  hostStart: number;
  kind: 'url' | 'scp' | 'schemeless' | 'none';
  pathEnd: number;
  pathStart: number;
  schemeEnd: number;
}

/**
 * Scan a GIT repository URL in linear time into its scheme, authority host, and path spans,
 * recognizing RFC 3986 `scheme://`, SCP-style `[user@]host:path`, and schemeless
 * `[user@]host/path` (requiring an interior dot in the host).
 */
function scanGitUrl(value: string): ParsedGitUrl {
  const len = value.length;
  // Path ends before any query string or fragment.
  let pathEnd = len;
  for (let i = 0; i < len; i++) {
    const code = value.charCodeAt(i);
    if (code === 63 || code === 35) {
      pathEnd = i;
      break;
    }
  }

  // 1. Standard RFC 3986 scheme://[userinfo@]host[:port]/path
  if (pathEnd > 0 && isAsciiLetter(value.charCodeAt(0))) {
    let i = 1;
    while (i < pathEnd && isSchemeChar(value.charCodeAt(i))) i++;
    if (
      i + 3 <= pathEnd &&
      value.charCodeAt(i) === 58 &&
      value.charCodeAt(i + 1) === 47 &&
      value.charCodeAt(i + 2) === 47
    ) {
      const authStart = i + 3;
      let authEnd = pathEnd;
      for (let j = authStart; j < pathEnd; j++) {
        if (value.charCodeAt(j) === 47) {
          authEnd = j;
          break;
        }
      }
      let at = -1;
      for (let j = authEnd - 1; j >= authStart; j--) {
        if (value.charCodeAt(j) === 64) {
          at = j;
          break;
        }
      }
      return {
        kind: 'url',
        schemeEnd: i,
        hostStart: at >= 0 ? at + 1 : authStart,
        hostEnd: authEnd,
        pathStart: authEnd,
        pathEnd,
      };
    }
  }

  let firstSlash = pathEnd;
  for (let i = 0; i < pathEnd; i++) {
    if (value.charCodeAt(i) === 47) {
      firstSlash = i;
      break;
    }
  }

  // 2. SCP-style [user@]host:path (or schemeless host:port/path), where ':' precedes any '/'.
  let scpAt = -1;
  let scpColon = -1;
  let inBrackets = false;
  let hasBrackets = false;
  for (let i = 0; i < firstSlash; i++) {
    const code = value.charCodeAt(i);
    if (code === 64 && !inBrackets) {
      scpAt = i;
    } else if (code === 91 && !inBrackets && (i === 0 || i === scpAt + 1)) {
      inBrackets = true;
      hasBrackets = true;
    } else if (code === 93 && inBrackets) {
      inBrackets = false;
    } else if (code === 58 && !inBrackets) {
      scpColon = i;
      break;
    }
  }

  if (scpColon > 0 && !inBrackets) {
    const hostStart = scpAt >= 0 ? scpAt + 1 : 0;
    if (
      scpColon > hostStart &&
      (scpAt >= 0 || hasBrackets || hasInteriorDot(value, hostStart, scpColon))
    ) {
      return {
        kind: 'scp',
        schemeEnd: 0,
        hostStart,
        hostEnd: scpColon,
        pathStart: scpColon + 1,
        pathEnd,
      };
    }
  }

  // 3. Schemeless [user@]host/path (requires a domain dot in host so bare Org/Repo stays intact).
  if (firstSlash > 0 && firstSlash < pathEnd) {
    let at = -1;
    for (let i = firstSlash - 1; i >= 0; i--) {
      if (value.charCodeAt(i) === 64) {
        at = i;
        break;
      }
    }
    const hostStart = at >= 0 ? at + 1 : 0;
    if (hasInteriorDot(value, hostStart, firstSlash)) {
      return {
        kind: 'schemeless',
        schemeEnd: 0,
        hostStart,
        hostEnd: firstSlash,
        pathStart: firstSlash,
        pathEnd,
      };
    }
  }

  return { kind: 'none', schemeEnd: 0, hostStart: 0, hostEnd: 0, pathStart: 0, pathEnd };
}

/**
 * Lowercase a GIT repository URL's scheme, authority host, and trailing `.GIT` suffix
 * (including before trailing `/`) in linear time while preserving path casing and caller syntax.
 */
export function normalizeGitWireUrl(name: string): string {
  const len = name.length;
  if (len === 0) return name;

  const { schemeEnd, hostStart, hostEnd, pathStart, pathEnd } = scanGitUrl(name);

  // Trailing .GIT / .Git suffix in the path (before any trailing '/' and before '?' / '#').
  let suffixEnd = pathEnd;
  while (suffixEnd > pathStart && name.charCodeAt(suffixEnd - 1) === 47) {
    suffixEnd--;
  }
  const dotGitStart =
    suffixEnd - pathStart >= 4 && isMixedOrUpperDotGit(name, suffixEnd - 4) ? suffixEnd - 4 : -1;

  const lowerScheme = schemeEnd > 0 && hasAsciiUpperRange(name, 0, schemeEnd);
  const lowerHost = hostEnd > hostStart && hasAsciiUpperRange(name, hostStart, hostEnd);
  if (!lowerScheme && !lowerHost && dotGitStart < 0) return name;

  let out = '';
  let pos = 0;
  if (lowerScheme) {
    out += name.slice(0, schemeEnd).toLowerCase();
    pos = schemeEnd;
  }
  if (lowerHost) {
    if (hostStart > pos) out += name.slice(pos, hostStart);
    out += name.slice(hostStart, hostEnd).toLowerCase();
    pos = hostEnd;
  }
  if (dotGitStart >= 0) {
    if (dotGitStart > pos) out += name.slice(pos, dotGitStart);
    out += '.git';
    pos = dotGitStart + 4;
  }
  if (pos < len) out += name.slice(pos);
  return out;
}

/**
 * Return the ordered, distinct wire target URLs to query on OSV for a `GIT` package name.
 * Lowercases scheme, authority host, and trailing `.GIT` first; adds a second full-lowercase
 * target only when ASCII uppercase letters remain (mixed-case path).
 */
export function gitTargetNames(name: string): [string] | [string, string] {
  const hostNormalized = normalizeGitWireUrl(name);
  if (!hasAsciiUpperRange(hostNormalized, 0, hostNormalized.length)) {
    return [hostNormalized];
  }
  return [hostNormalized, hostNormalized.toLowerCase()];
}

/**
 * Canonicalize a GIT repository URL in linear time for matching package-less `GIT` `ranges[].repo`
 * values against a queried `GIT` package name, mirroring OSV.dev's URL matching rules:
 * strips scheme, userinfo, query/fragment, trailing `/` runs, and at most one trailing `.git`
 * (case-insensitive, only after a non-`/` path char); lowercases host; preserves `:port` and path
 * casing; keeps SCP-style `[user@]host:path` distinct from URL forms; returns `undefined` for
 * empty, whitespace-only, pathless, or non-repo values.
 */
export function canonicalGitRepo(value: string): string | undefined {
  if (value.length === 0) return undefined;
  const { kind, hostStart, hostEnd, pathStart, pathEnd } = scanGitUrl(value);
  if (kind === 'none' || hostEnd <= hostStart || pathStart >= pathEnd) return undefined;
  const end = stripTrailingSlashAndDotGit(value, pathStart, pathEnd);
  if (end <= pathStart) return undefined;
  const host = value.slice(hostStart, hostEnd).toLowerCase();
  const path = value.slice(pathStart, end);
  return kind === 'scp' ? `scp:${host}:${path}` : `${host}${path}`;
}
