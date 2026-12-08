import definitions from './schemas.json' with { type: 'json' };
export const schemas = definitions;
export class ContractError extends Error {
    code;
    path;
    status;
    constructor(code, path, status = 400) {
        super(code + ': ' + path);
        this.code = code;
        this.path = path;
        this.status = status;
        this.name = 'ContractError';
    }
}
const reject = (path, reason = 'invalid_input') => { throw new ContractError(reason, path); };
function format(value, name) {
    if (name === 'uuid')
        return /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(value);
    if (name === 'date')
        return validDay(value);
    if (name === 'date-time')
        return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/.test(value) && Number.isFinite(Date.parse(value)) && validDay(value.slice(0, 10));
    if (name === 'email')
        return /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(value);
    if (name === 'uri') {
        try {
            const u = new URL(value);
            return u.protocol === 'https:' && !u.username && !u.password && !u.hash && !u.port && !u.search && !/^(localhost|127\.|\[|0\.)/.test(u.hostname);
        }
        catch {
            return false;
        }
    }
    throw new Error('Unsupported contract format ' + name);
}
export function validDay(value) { const d = new Date(value + 'T00:00:00Z'); return /^\d{4}-\d{2}-\d{2}$/.test(value) && Number.isFinite(d.valueOf()) && d.toISOString().slice(0, 10) === value; }
function matches(value, schema, path) {
    if (schema.$ref) {
        const name = String(schema.$ref).replace('#/components/schemas/', '');
        if (!schemas[name])
            throw Error('Unresolved schema ' + name);
        return matches(value, schemas[name], path);
    }
    for (const key of ['oneOf', 'anyOf'])
        if (schema[key]) {
            let passed = 0;
            for (const candidate of schema[key]) {
                try {
                    matches(value, candidate, path);
                    passed++;
                }
                catch (e) {
                    if (!(e instanceof ContractError))
                        throw e;
                }
            }
            if (!passed || (key === 'oneOf' && passed !== 1))
                reject(path);
            return;
        }
    if ('const' in schema && JSON.stringify(value) !== JSON.stringify(schema.const))
        reject(path);
    if (schema.enum && !schema.enum.includes(value))
        reject(path);
    if (schema.type === 'null') {
        if (value !== null)
            reject(path);
        return;
    }
    if (schema.type === 'object') {
        if (value === null || typeof value !== 'object' || Array.isArray(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value)))
            reject(path);
        const data = value, properties = schema.properties;
        for (const key of schema.required)
            if (!Object.hasOwn(data, key))
                reject(path + '.' + key);
        for (const [key, item] of Object.entries(data)) {
            if (!Object.hasOwn(properties, key))
                reject(path + '.' + key);
            matches(item, properties[key], path + '.' + key);
        }
    }
    else if (schema.type === 'array') {
        if (!Array.isArray(value))
            reject(path);
        const data = value;
        if (data.length < Number(schema.minItems ?? 0) || data.length > Number(schema.maxItems ?? Infinity))
            reject(path);
        data.forEach((v, i) => matches(v, schema.items, path + '[' + i + ']'));
    }
    else if (schema.type === 'string') {
        if (typeof value !== 'string')
            reject(path);
        const text = value, chars = Array.from(text);
        if (chars.some(c => c.length === 1 && c.charCodeAt(0) >= 0xd800 && c.charCodeAt(0) <= 0xdfff) || chars.length < Number(schema.minLength ?? 0) || chars.length > Number(schema.maxLength ?? Infinity) || schema.pattern && !new RegExp(String(schema.pattern), 'u').test(text) || schema.format && !format(text, String(schema.format)))
            reject(path);
    }
    else if (schema.type === 'integer') {
        if (!Number.isSafeInteger(value) || Number(value) < Number(schema.minimum ?? -Infinity) || Number(value) > Number(schema.maximum ?? Infinity))
            reject(path);
    }
    else if (schema.type === 'boolean') {
        if (typeof value !== 'boolean')
            reject(path);
    }
}
export function validate(name, value) { if (!schemas[name])
    throw Error('Unknown schema ' + name); matches(value, schemas[name], '$'); return value; }
export function validateRequest(name, value) {
    let bytes;
    try {
        bytes = new TextEncoder().encode(JSON.stringify(value)).byteLength;
    }
    catch {
        return reject('$');
    }
    if (bytes > 32768)
        throw new ContractError('request_too_large', '$', 413);
    const result = validate(name, value);
    if (name === 'Review') {
        const review = value;
        if (review.decision === 'approve' && !Object.values(review.checklist).every(v => v === true))
            reject('$.checklist');
    }
    if (name === 'CreateDraft') {
        const draft = value;
        const extension = { 'documentation': 'Documentation', 'bpid': 'Bpid', 'portal-links': 'PortalLinks', 'contact': 'Contact', 'social-links': 'SocialLinks' };
        if (draft.kind !== 'ikp-profile')
            validateExtension(extension[draft.kind], draft.content);
    }
    return result;
}
export function validateExtension(name, value) {
    validateRequest(name, value);
    if (name === 'Documentation') {
        const d = value;
        if (d.datePrecision === 'day' && !validDay(d.occurredOn) || d.datePrecision === 'month' && !/^\d{4}-(0[1-9]|1[0-2])$/.test(d.occurredOn))
            reject('$.occurredOn');
    }
    if (name === 'SocialLinks')
        for (const link of value) {
            const allowed = { youtube: ['youtube.com', 'www.youtube.com'], instagram: ['instagram.com', 'www.instagram.com'], facebook: ['facebook.com', 'www.facebook.com'], x: ['x.com', 'www.x.com'] };
            if (!allowed[link.platform].includes(new URL(link.url).hostname))
                reject('$.url');
        }
}
