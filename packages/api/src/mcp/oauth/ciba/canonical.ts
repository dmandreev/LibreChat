import { createHash } from 'crypto';

function normalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(normalize);
  }
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value)
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([key, nested]) => [key, normalize(nested)]),
    );
  }
  return value;
}

export function canonicalArguments(value: unknown): string {
  return JSON.stringify(normalize(value));
}

export function hashArguments(value: unknown): string {
  return createHash('sha256').update(canonicalArguments(value), 'utf8').digest('base64url');
}
