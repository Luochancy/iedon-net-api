import { visit } from 'jsonc-parser';

const maxResponseBytes = 256 * 1024;
const maxJsonDepth = 32;
const utf8 = new TextDecoder('utf-8', { fatal: true });

function validateJson(text) {
  const parents = [];
  const begin = value => {
    if (parents.length >= maxJsonDepth) throw new Error('OIDC JSON nesting limit exceeded');
    parents.push(value);
  };
  visit(text, {
    onObjectBegin: () => begin(new Set()),
    onObjectEnd: () => parents.pop(),
    onArrayBegin: () => begin(null),
    onArrayEnd: () => parents.pop(),
    onObjectProperty(name) {
      const keys = parents.at(-1);
      if (keys.has(name)) throw new Error('Duplicate OIDC JSON member');
      keys.add(name);
    },
    onError() { throw new Error('Invalid OIDC JSON'); },
  }, { disallowComments: true, allowTrailingComma: false });
}

function validateJwtJson(jwt) {
  const segments = jwt.split('.');
  if (segments.length !== 3 || segments.some(segment => !/^[A-Za-z0-9_-]+$/.test(segment))) {
    throw new Error('Malformed signed OIDC response');
  }
  for (const segment of segments.slice(0, 2)) validateJson(utf8.decode(Buffer.from(segment, 'base64url')));
}

export async function inspectOidcResponse(response) {
  if (!response.body) return response;
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxResponseBytes) throw new Error('OIDC response exceeds the byte limit');
      chunks.push(value);
    }
  } catch (error) {
    void reader.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }
  const bytes = Buffer.concat(chunks, size);
  const text = utf8.decode(bytes);
  const mediaType = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() ?? '';
  if (mediaType === 'application/json' || mediaType.endsWith('+json')) {
    validateJson(text);
    const data = JSON.parse(text);
    if (typeof data?.id_token === 'string') validateJwtJson(data.id_token);
  } else if (mediaType === 'application/jwt') {
    validateJwtJson(text);
  } else if (response.ok) {
    throw new Error('Unexpected OIDC response media type');
  }
  const headers = new Headers(response.headers);
  headers.delete('content-encoding');
  headers.delete('content-length');
  return new Response(bytes, { status: response.status, statusText: response.statusText, headers });
}
