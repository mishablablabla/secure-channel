// WebCrypto з тими самими параметрами, що й на сервері:
// RSA-OAEP(SHA-256), ключ у форматі SPKI/base64; AES-256-CBC + PKCS7; SHA-256.
export interface AesKey {
  key: string;
  iv: string;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const toBase64 = (data: ArrayBuffer | Uint8Array): string =>
  btoa(String.fromCharCode(...new Uint8Array(data)));

export const fromBase64 = (text: string): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

export function generateAesKey(): AesKey {
  return {
    key: toBase64(crypto.getRandomValues(new Uint8Array(32))),
    iv: toBase64(crypto.getRandomValues(new Uint8Array(16))),
  };
}

export async function rsaEncrypt(publicKey: string, plainText: string): Promise<string> {
  const key = await crypto.subtle.importKey('spki', fromBase64(publicKey), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  return toBase64(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, encoder.encode(plainText)));
}

const importAes = (aes: AesKey) =>
  crypto.subtle.importKey('raw', fromBase64(aes.key), 'AES-CBC', false, ['encrypt', 'decrypt']);

export async function aesEncrypt(aes: AesKey, plainText: string): Promise<string> {
  const params = { name: 'AES-CBC', iv: fromBase64(aes.iv) };
  return toBase64(await crypto.subtle.encrypt(params, await importAes(aes), encoder.encode(plainText)));
}

export async function aesDecrypt(aes: AesKey, cipherText: string): Promise<string> {
  const params = { name: 'AES-CBC', iv: fromBase64(aes.iv) };
  return decoder.decode(await crypto.subtle.decrypt(params, await importAes(aes), fromBase64(cipherText)));
}

export async function sha256(data: string): Promise<string> {
  return toBase64(await crypto.subtle.digest('SHA-256', encoder.encode(data)));
}
