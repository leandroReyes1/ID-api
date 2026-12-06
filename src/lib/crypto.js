import crypto from 'crypto';

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('hex');

export const generateNumericCode = () => String(crypto.randomInt(100000, 1000000));

export const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');

export const safeEqual = (a, b) => {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
};

export const slugify = (text) =>
  String(text)
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40) || 'proyecto';

export const generateClientCredentials = (slug) => ({
  clientId: `${slug}_${randomToken(4)}`,
  clientSecret: `cs_${randomToken(32)}`,
});

export const generateLiveClientCredentials = (slug) => ({
  liveClientId: `${slug}_live_${randomToken(4)}`,
  liveClientSecret: `cs_live_${randomToken(32)}`,
});
