/**
 * @fileoverview Linear-time GIT repository URL wire normalization and case-variant target
 * derivation for OSV.dev `GIT` queries.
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

/** True when `value.slice(start, start + 4)` is `.git` with at least one uppercase letter. */
function isMixedOrUpperDotGit(value: string, start: number): boolean {
  if (value.charCodeAt(start) !== 46) return false;
  const g = value.charCodeAt(start + 1);
  const i = value.charCodeAt(start + 2);
  const t = value.charCodeAt(start + 3);
  const isGit = (g === 71 || g === 103) && (i === 73 || i === 105) && (t === 84 || t === 116);
  return isGit && (g === 71 || i === 73 || t === 84);
}

/**
 * Lowercase a GIT repository URL's scheme, authority host, and trailing `.GIT` suffix
 * (including before trailing `/`) in linear time while preserving path casing and caller syntax.
 */
export function normalizeGitWireUrl(name: string): string {
  const len = name.length;
  if (len === 0) return name;

  // Path ends before any query string or fragment.
  let pathEnd = len;
  for (let i = 0; i < len; i++) {
    const code = name.charCodeAt(i);
    if (code === 63 || code === 35) {
      pathEnd = i;
      break;
    }
  }

  let schemeEnd = 0;
  let hostStart = 0;
  let hostEnd = 0;
  let pathStart = 0;

  // 1. Standard RFC 3986 scheme://[userinfo@]host[:port]/path
  let matchedScheme = false;
  if (isAsciiLetter(name.charCodeAt(0))) {
    let i = 1;
    while (i < pathEnd && isSchemeChar(name.charCodeAt(i))) i++;
    if (
      i + 3 <= pathEnd &&
      name.charCodeAt(i) === 58 &&
      name.charCodeAt(i + 1) === 47 &&
      name.charCodeAt(i + 2) === 47
    ) {
      matchedScheme = true;
      schemeEnd = i;
      const authStart = i + 3;
      let authEnd = pathEnd;
      for (let j = authStart; j < pathEnd; j++) {
        if (name.charCodeAt(j) === 47) {
          authEnd = j;
          break;
        }
      }
      let at = -1;
      for (let j = authEnd - 1; j >= authStart; j--) {
        if (name.charCodeAt(j) === 64) {
          at = j;
          break;
        }
      }
      hostStart = at >= 0 ? at + 1 : authStart;
      hostEnd = authEnd;
      pathStart = authEnd;
    }
  }

  if (!matchedScheme) {
    let firstSlash = pathEnd;
    for (let i = 0; i < pathEnd; i++) {
      if (name.charCodeAt(i) === 47) {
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
      const code = name.charCodeAt(i);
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

    let matchedHost = false;
    if (scpColon > 0 && !inBrackets) {
      const candidateStart = scpAt >= 0 ? scpAt + 1 : 0;
      const candidateEnd = scpColon;
      if (
        candidateEnd > candidateStart &&
        (scpAt >= 0 || hasBrackets || hasInteriorDot(name, candidateStart, candidateEnd))
      ) {
        matchedHost = true;
        hostStart = candidateStart;
        hostEnd = candidateEnd;
        pathStart = scpColon + 1;
      }
    }

    // 3. Schemeless [user@]host/path (requires a domain dot in host so bare Org/Repo stays intact).
    if (!matchedHost && firstSlash > 0 && firstSlash < pathEnd) {
      let at = -1;
      for (let i = firstSlash - 1; i >= 0; i--) {
        if (name.charCodeAt(i) === 64) {
          at = i;
          break;
        }
      }
      const candidateStart = at >= 0 ? at + 1 : 0;
      if (hasInteriorDot(name, candidateStart, firstSlash)) {
        hostStart = candidateStart;
        hostEnd = firstSlash;
        pathStart = firstSlash;
      }
    }
  }

  // 4. Trailing .GIT / .Git suffix in the path (before any trailing '/' and before '?' / '#').
  let suffixEnd = pathEnd;
  while (suffixEnd > pathStart && name.charCodeAt(suffixEnd - 1) === 47) {
    suffixEnd--;
  }
  let dotGitStart = -1;
  if (suffixEnd - pathStart >= 4 && isMixedOrUpperDotGit(name, suffixEnd - 4)) {
    dotGitStart = suffixEnd - 4;
  }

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
