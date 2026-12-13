#!/usr/bin/env node
/**
 * CI & local validator for `registry.json`.
 * Mirrors the strict security & schema rules enforced by Collate (`engine/src/skill_marketplace.rs`).
 */
import { lstat, readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REGISTRY_PATH = path.join(REPO_ROOT, 'registry.json');
const SELF_REPO_URL = 'https://github.com/dashingmonkey/collate-skills';

const MAX_BYTES = 1_048_576;
const MAX_SKILLS = 500;
const MAX_SKILL_MD_BYTES = 65_536;
const MAX_OFFICIAL_DIR_BYTES = 512 * 1024;
const MAX_OFFICIAL_DIR_FILES = 64;
const MAX_NAME_CHARS = 80;
const MAX_DESC_CHARS = 300;
const MAX_AUTHOR_CHARS = 64;
const MAX_LICENSE_CHARS = 32;
const MAX_VERSION_CHARS = 32;
const MAX_GIT_REF_CHARS = 128;
const MAX_TAGS_COUNT = 5;
const MAX_REQUIRES_COUNT = 16;
const MAX_REQUIRES_ITEM_CHARS = 40;
const MAX_LOCALES_COUNT = 10;

const ID_RE = /^(official|community)\/[a-z0-9][a-z0-9._-]{1,63}$/;
const SEMVER_RE = /^\d+\.\d+\.\d+$/;
const SHA_RE = /^[0-9a-f]{40}$/i;
const RFC3339_RE = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?([Zz]|[+-](\d{2}):(\d{2}))$/;
const ALLOWED_CAPS = new Set(['readonly', 'subagent', 'bash', 'write', 'interactive', 'sandbox']);
const CONTROLLED_TAGS = new Set([
  'security',
  'performance',
  'database',
  'concurrency',
  'architecture',
  'testing',
  'frontend',
  'backend',
  'rust',
  'typescript',
  'python',
  'go',
  'java',
  'devops',
]);
const FLOATING_REFS = new Set(['main', 'master', 'head']);

function hasControlChars(s) {
  return /[\u0000-\u001f\u007f-\u009f]/.test(s);
}

function charLength(s) {
  return Array.from(s).length;
}

function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function isFloatingGitRef(gitRef) {
  const lower = gitRef.toLowerCase();
  return FLOATING_REFS.has(lower) || lower.startsWith('refs/heads/');
}

function isValidRfc3339(raw) {
  if (typeof raw !== 'string') return false;
  const m = RFC3339_RE.exec(raw);
  if (!m) return false;
  const year = Number.parseInt(m[1], 10);
  const month = Number.parseInt(m[2], 10);
  const day = Number.parseInt(m[3], 10);
  const hour = Number.parseInt(m[4], 10);
  const minute = Number.parseInt(m[5], 10);
  const second = Number.parseInt(m[6], 10);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  if (hour > 23 || minute > 59 || second > 59) return false;
  if (m[8] !== undefined && m[9] !== undefined) {
    const tzHour = Number.parseInt(m[8], 10);
    const tzMin = Number.parseInt(m[9], 10);
    if (tzHour > 23 || tzMin > 59) return false;
  }
  const probe = new Date(0);
  probe.setUTCFullYear(year, month - 1, day);
  if (probe.getUTCFullYear() !== year || probe.getUTCMonth() !== month - 1 || probe.getUTCDate() !== day) {
    return false;
  }
  return Number.isFinite(Date.parse(raw));
}

function validateHttpsUrl(raw, label) {
  if (typeof raw !== 'string') throw new Error(`${label} must be a string`);
  const trimmed = raw.trim();
  if (!trimmed || trimmed !== raw || !trimmed.startsWith('https://') || /\s/.test(trimmed) || hasControlChars(trimmed)) {
    throw new Error(`${label} must be a clean https:// URL`);
  }
  const parsed = new URL(trimmed);
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    throw new Error(`${label} must not contain credentials`);
  }
  if (!parsed.hostname || parsed.hostname.startsWith('-')) {
    throw new Error(`${label} has invalid hostname`);
  }
  return parsed;
}

function validateMarketplaceGitUrl(raw, label) {
  const parsed = validateHttpsUrl(raw, label);
  if (parsed.search || parsed.hash) {
    throw new Error(`${label} must not contain query or fragment`);
  }
  if (parsed.pathname.endsWith('/')) {
    throw new Error(`${label} must not end with '/'`);
  }
  const lowerPath = parsed.pathname.toLowerCase();
  if (lowerPath.endsWith('.git') || lowerPath.includes('/tree/') || lowerPath.includes('/blob/')) {
    throw new Error(`${label} must be a bare repository URL without .git, /tree/, or /blob/`);
  }
  const segments = parsed.pathname.split('/').filter(Boolean);
  if (segments.length < 2) {
    throw new Error(`${label} must include owner/repo`);
  }
  return parsed;
}

function validateLocalizedMap(raw, maxChars, label) {
  if (!isPlainObject(raw)) throw new Error(`${label} must be an object`);
  const entries = Object.entries(raw);
  if (entries.length === 0 || entries.length > MAX_LOCALES_COUNT) {
    throw new Error(`${label} must contain 1..=${MAX_LOCALES_COUNT} locale entries`);
  }
  for (const [k, v] of entries) {
    const key = k.trim();
    if (!key || key.length > 16 || hasControlChars(key)) {
      throw new Error(`${label} contains invalid locale key "${k}"`);
    }
    if (typeof v !== 'string') throw new Error(`${label}.${k} must be a string`);
    const val = v.trim();
    if (!val || hasControlChars(val) || charLength(val) > maxChars) {
      throw new Error(`${label}.${k} must be non-empty, <= ${maxChars} chars, without control chars`);
    }
  }
  if (!raw['zh-CN']?.trim() || !raw.en?.trim()) {
    throw new Error(`${label} must provide both "zh-CN" and "en" entries`);
  }
}

function validateSubpath(raw, label) {
  if (typeof raw !== 'string') throw new Error(`${label} must be a string`);
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (
    trimmed.includes('\0') ||
    trimmed.includes('\\') ||
    trimmed.startsWith('/') ||
    /^[a-zA-Z]:/.test(trimmed) ||
    hasControlChars(trimmed)
  ) {
    throw new Error(`${label} contains unsafe path characters`);
  }
  const segments = trimmed.split('/').filter(Boolean);
  if (segments.some((seg) => seg === '.' || seg === '..')) {
    throw new Error(`${label} must not contain '.' or '..'`);
  }
  return segments.length > 0 ? segments.join('/') : null;
}

function normalizeGitIdentity(parsedUrl, normalizedSubpath) {
  const host = parsedUrl.hostname.toLowerCase();
  const port = parsedUrl.port && parsedUrl.port !== '443' ? `:${parsedUrl.port}` : '';
  const cleanPath = parsedUrl.pathname.replace(/\/+$/, '');
  return `https://${host}${port}${cleanPath}#${normalizedSubpath ?? ''}`;
}

async function validateLocalOfficialSkill(subpath, id) {
  if (!subpath) {
    throw new Error(`${id}: in-repo official skill must declare a subpath`);
  }
  const dir = path.join(REPO_ROOT, subpath);
  const skillMdPath = path.join(dir, 'SKILL.md');
  const st = await lstat(skillMdPath);
  if (!st.isFile() || st.isSymbolicLink()) {
    throw new Error(`${id}: ${subpath}/SKILL.md must be a regular file`);
  }
  if (st.size > MAX_SKILL_MD_BYTES) {
    throw new Error(`${id}: ${subpath}/SKILL.md exceeds ${MAX_SKILL_MD_BYTES} bytes`);
  }
  const text = await readFile(skillMdPath, 'utf8');
  if (!/^---\r?\n[\s\S]*?\r?\n---/.test(text)) {
    throw new Error(`${id}: ${subpath}/SKILL.md must begin with YAML frontmatter`);
  }

  let fileCount = 0;
  let totalBytes = 0;
  async function walk(cur) {
    const entries = await readdir(cur, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(cur, entry.name);
      const info = await lstat(full);
      if (info.isSymbolicLink()) {
        throw new Error(`${id}: symlinks are forbidden (${path.relative(REPO_ROOT, full)})`);
      }
      if (info.isDirectory()) {
        await walk(full);
      } else if (info.isFile()) {
        fileCount += 1;
        totalBytes += info.size;
      }
    }
  }
  await walk(dir);
  if (fileCount > MAX_OFFICIAL_DIR_FILES || totalBytes > MAX_OFFICIAL_DIR_BYTES) {
    throw new Error(
      `${id}: official directory exceeds limits (${fileCount} files / ${totalBytes} bytes)`,
    );
  }
}

async function main() {
  const raw = await readFile(REGISTRY_PATH);
  if (raw.byteLength > MAX_BYTES) {
    throw new Error(`registry.json exceeds ${MAX_BYTES} bytes`);
  }
  const data = JSON.parse(raw.toString('utf8'));
  if (!isPlainObject(data)) throw new Error('registry.json must be a JSON object');
  if (data.schemaVersion !== 1) throw new Error(`Unsupported schemaVersion: ${data.schemaVersion}`);
  if (!isValidRfc3339(data.updatedAt)) throw new Error('updatedAt must be a valid RFC 3339 timestamp');
  if (!Array.isArray(data.skills) || data.skills.length > MAX_SKILLS) {
    throw new Error(`skills must be an array with at most ${MAX_SKILLS} entries`);
  }

  const seenIds = new Set();
  const seenIdentities = new Set();

  for (const item of data.skills) {
    if (!isPlainObject(item)) throw new Error('Invalid skill entry');
    if (typeof item.id !== 'string' || !ID_RE.test(item.id.trim())) {
      throw new Error(`Invalid skill id: ${item.id}`);
    }
    const id = item.id.trim();
    const tier = typeof item.tier === 'string' ? item.tier.trim() : '';
    if (tier !== 'official' && tier !== 'community') {
      throw new Error(`Invalid tier for ${id}`);
    }
    if (!id.startsWith(`${tier}/`)) {
      throw new Error(`ID prefix mismatch for ${id}`);
    }
    if (seenIds.has(id)) throw new Error(`Duplicate skill id: ${id}`);
    seenIds.add(id);

    if (item.version !== undefined && item.version !== null) {
      if (typeof item.version !== 'string') throw new Error(`Invalid version for ${id}`);
      const ver = item.version.trim();
      if (ver && (charLength(ver) > MAX_VERSION_CHARS || hasControlChars(ver))) {
        throw new Error(`Invalid version for ${id}`);
      }
    }

    validateLocalizedMap(item.name, MAX_NAME_CHARS, `${id}.name`);
    validateLocalizedMap(item.description, MAX_DESC_CHARS, `${id}.description`);

    if (typeof item.author !== 'string' || !item.author.trim() || charLength(item.author.trim()) > MAX_AUTHOR_CHARS || hasControlChars(item.author)) {
      throw new Error(`Invalid author for ${id}`);
    }
    if (typeof item.license !== 'string' || !item.license.trim() || charLength(item.license.trim()) > MAX_LICENSE_CHARS || hasControlChars(item.license)) {
      throw new Error(`Invalid license for ${id}`);
    }

    if (!Array.isArray(item.tags) || item.tags.length < 1 || item.tags.length > MAX_TAGS_COUNT) {
      throw new Error(`Invalid tags count for ${id}`);
    }
    const seenTags = new Set();
    for (const rawTag of item.tags) {
      if (typeof rawTag !== 'string' || !CONTROLLED_TAGS.has(rawTag)) {
        throw new Error(`Tag "${rawTag}" for ${id} is not in the controlled tag vocabulary`);
      }
      if (seenTags.has(rawTag)) {
        throw new Error(`Duplicate tag "${rawTag}" for ${id}`);
      }
      seenTags.add(rawTag);
    }

    const parsedGitUrl = validateMarketplaceGitUrl(item.gitUrl, `${id}.gitUrl`);

    if (typeof item.gitRef !== 'string') throw new Error(`Invalid gitRef for ${id}`);
    const gitRef = item.gitRef.trim();
    if (!gitRef || charLength(gitRef) > MAX_GIT_REF_CHARS || gitRef.startsWith('-') || gitRef.includes('..') || /\s/.test(gitRef) || hasControlChars(gitRef)) {
      throw new Error(`Invalid gitRef for ${id}`);
    }
    const isFloatingRef = isFloatingGitRef(gitRef);
    const gitRefIsSha = SHA_RE.test(gitRef);
    if (tier === 'community' && isFloatingRef) {
      throw new Error(`Community skill ${id} cannot use floating gitRef "${gitRef}"`);
    }

    let commitSha = null;
    if (item.commitSha !== undefined && item.commitSha !== null) {
      if (typeof item.commitSha !== 'string' || !SHA_RE.test(item.commitSha.trim())) {
        throw new Error(`Invalid commitSha for ${id}`);
      }
      commitSha = item.commitSha.trim().toLowerCase();
    }

    if (tier === 'community' && !commitSha && !gitRefIsSha) {
      throw new Error(`Community skill ${id} must pin commitSha or a 40-char SHA gitRef`);
    }
    if (commitSha) {
      if (isFloatingRef) {
        throw new Error(`Skill ${id} cannot combine floating gitRef "${gitRef}" with commitSha`);
      }
      if (gitRefIsSha && gitRef.toLowerCase() !== commitSha) {
        throw new Error(`Skill ${id} has mismatched gitRef and commitSha`);
      }
    }

    const normalizedSubpath =
      item.subpath !== undefined && item.subpath !== null
        ? validateSubpath(item.subpath, `${id}.subpath`)
        : null;

    const identity = normalizeGitIdentity(parsedGitUrl, normalizedSubpath);
    if (seenIdentities.has(identity)) {
      throw new Error(`Duplicate normalized (gitUrl, subpath) identity "${identity}" for ${id}`);
    }
    seenIdentities.add(identity);

    if (item.homepage !== undefined && item.homepage !== null && item.homepage !== '') {
      validateHttpsUrl(item.homepage, `${id}.homepage`);
    }

    if (!Array.isArray(item.caps) || item.caps.length === 0 || item.caps.some((c) => typeof c !== 'string' || !ALLOWED_CAPS.has(c))) {
      throw new Error(`Invalid caps for ${id}`);
    }

    if (!Array.isArray(item.requires) || item.requires.length > MAX_REQUIRES_COUNT) {
      throw new Error(`Invalid requires for ${id}`);
    }
    for (const req of item.requires) {
      if (typeof req !== 'string' || !req.trim() || charLength(req.trim()) > MAX_REQUIRES_ITEM_CHARS || hasControlChars(req)) {
        throw new Error(`Invalid requires item "${req}" for ${id}`);
      }
    }

    if (item.minAppVersion !== undefined && item.minAppVersion !== null) {
      if (typeof item.minAppVersion !== 'string' || !SEMVER_RE.test(item.minAppVersion.trim())) {
        throw new Error(`Invalid minAppVersion for ${id}`);
      }
    }

    if (tier === 'official' && item.gitUrl.toLowerCase() === SELF_REPO_URL) {
      await validateLocalOfficialSkill(normalizedSubpath, id);
    }
  }

  console.log(`Validated registry.json successfully (${data.skills.length} skills).`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
