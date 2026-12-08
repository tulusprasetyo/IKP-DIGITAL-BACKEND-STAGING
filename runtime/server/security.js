import { createHash, createHmac, randomBytes, timingSafeEqual, scrypt, } from "node:crypto";
export class ApiError extends Error {
    status;
    code;
    constructor(status, code) {
        super(code);
        this.status = status;
        this.code = code;
    }
}
export const digest = (value) => createHash("sha256").update(value).digest("hex");
export const random = () => randomBytes(32).toString("hex");
export function equal(a, b) {
    const x = Buffer.from(a), y = Buffer.from(b);
    return x.length === y.length && timingSafeEqual(x, y);
}
export const mac = (key, value) => createHmac("sha256", Buffer.from(key, "hex")).update(value).digest("hex");
export const sessionCookie = "__Host-ikp_cms_session", preCookie = "__Host-ikp_cms_pre";
export function cookie(name, value, seconds) {
    return (name +
        "=" +
        value +
        "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=" +
        Math.max(0, Math.floor(seconds)));
}
export function cookies(raw) {
    const result = Object.create(null);
    for (const part of (raw ?? "").split(";")) {
        if (!part.trim())
            continue;
        const i = part.indexOf("=");
        const name = part.slice(0, i).trim(), value = part.slice(i + 1).trim();
        if (i < 1 || Object.hasOwn(result, name))
            throw new ApiError(400, "invalid_input");
        result[name] = value;
    }
    return result;
}
export function newPre(key, now) {
    const value = Math.floor(now / 1000) + "." + random();
    return value + "." + mac(key, "binding:" + value);
}
export function validPre(key, value, now) {
    const m = value.match(/^(\d{10})\.([a-f0-9]{64})\.([a-f0-9]{64})$/);
    return (!!m &&
        Number(m[1]) <= now / 1000 &&
        now / 1000 - Number(m[1]) < 300 &&
        equal(m[3], mac(key, "binding:" + m[1] + "." + m[2])));
}
export class Limiter {
    max;
    windowMs;
    clock;
    buckets = new Map();
    constructor(max, windowMs, clock = Date.now) {
        this.max = max;
        this.windowMs = windowMs;
        this.clock = clock;
    }
    take(key) {
        const now = this.clock();
        for (const [k, v] of this.buckets)
            if (now - v.start >= this.windowMs)
                this.buckets.delete(k);
        const old = this.buckets.get(key);
        if (!old) {
            if (this.buckets.size >= 10000)
                throw new ApiError(429, "rate_limited");
            this.buckets.set(key, { start: now, count: 1 });
            return;
        }
        if (++old.count > this.max)
            throw new ApiError(429, "rate_limited");
    }
}
let scryptActive = 0;
export async function verifyPassword(password, stored) {
    if (scryptActive >= 2)
        throw new ApiError(429, "rate_limited");
    scryptActive++;
    try {
        const m = stored?.match(/^scrypt\$32768\$8\$1\$([a-f0-9]{32})\$([a-f0-9]{128})$/);
        const salt = m ? Buffer.from(m[1], "hex") : randomBytes(16);
        const expected = m ? Buffer.from(m[2], "hex") : randomBytes(64);
        const actual = await new Promise((resolve, reject) => scrypt(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }, (e, key) => (e ? reject(e) : resolve(key))));
        return !!m && timingSafeEqual(actual, expected);
    }
    finally {
        scryptActive--;
    }
}
