import { readFileSync } from 'node:fs';

interface Config {
  appId: string;
  privateKey: string;
  installationId: number;
}

let config: Config | null = null;

function readSecret(name: string): string {
  const filePath = process.env[`${name}_FILE`];
  if (filePath) return readFileSync(filePath, 'utf8').trim();
  const val = process.env[name];
  if (!val) throw new Error(`Missing secret: ${name}`);
  return val;
}

function getConfig(): Config {
  if (config) return config;
  const appId = readSecret('DEVSECOPS_APP_ID');
  const privateKey = readSecret('DEVSECOPS_APP_PRIVATE_KEY').replace(/\\n/g, '\n');
  const rawId = Number(readSecret('DEVSECOPS_INSTALLATION_ID'));
  if (!Number.isInteger(rawId) || rawId <= 0) {
    throw new Error(`DEVSECOPS_INSTALLATION_ID is not a valid positive integer: ${rawId}`);
  }
  config = { appId, privateKey, installationId: rawId };
  return config;
}

let cachedToken: { value: string; expiresAt: number } | null = null;
let inFlight: Promise<string> | null = null;

export async function getInstallationToken(): Promise<string> {
  const now = Date.now();
  if (cachedToken && cachedToken.expiresAt - now > 5 * 60 * 1000) {
    return cachedToken.value;
  }
  if (inFlight) return inFlight;
  inFlight = mintToken().finally(() => {
    inFlight = null;
  });
  return inFlight;
}

async function mintToken(): Promise<string> {
  const { installationId } = getConfig();
  const jwt = await generateAppJWT();
  const res = await fetch(
    `https://api.github.com/app/installations/${installationId}/access_tokens`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'devsecops-dashboard',
      },
      signal: AbortSignal.timeout(10_000),
    }
  );
  if (!res.ok) {
    const body = await res.text();
    console.error(`GitHub App token mint failed (${res.status}): ${body}`);
    throw new Error(`GitHub App token mint failed: ${res.status}`);
  }
  const data = await res.json();
  if (typeof data.token !== 'string' || typeof data.expires_at !== 'string') {
    throw new Error('GitHub App token response has unexpected shape');
  }
  cachedToken = { value: data.token, expiresAt: new Date(data.expires_at).getTime() };
  return data.token;
}

async function generateAppJWT(): Promise<string> {
  const { appId, privateKey } = getConfig();
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const payload = { iat: now - 60, exp: now + 540, iss: appId };

  const b64url = (obj: object) =>
    Buffer.from(JSON.stringify(obj)).toString('base64url');

  const unsigned = `${b64url(header)}.${b64url(payload)}`;
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToDer(privateKey),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    key,
    new TextEncoder().encode(unsigned)
  );
  const sigB64 = Buffer.from(new Uint8Array(sig)).toString('base64url');
  return `${unsigned}.${sigB64}`;
}

function pemToDer(pem: string): ArrayBuffer {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
  const bin = atob(b64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}
