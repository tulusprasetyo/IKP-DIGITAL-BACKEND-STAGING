import { randomBytes } from "node:crypto";
import { ContractError, validate, validateRequest, } from "../contracts/validation.js";
import { repository, databaseFailure, } from "./repository.js";
import { ApiError, random, digest, mac, equal, cookies, cookie, newPre, validPre, sessionCookie, preCookie, } from "./security.js";
const ok = (schema, value) => {
    try {
        return validate(schema, value);
    }
    catch {
        throw new ApiError(503, "unavailable");
    }
};
async function body(req) {
    if (req.headers["content-type"]?.split(";")[0].trim() !== "application/json")
        throw new ApiError(415, "unsupported_media");
    if (req.headers["content-encoding"] &&
        req.headers["content-encoding"] !== "identity")
        throw new ApiError(415, "unsupported_media");
    if (Number(req.headers["content-length"] ?? 0) > 32768)
        throw new ApiError(413, "request_too_large");
    const chunks = [];
    let bytes = 0;
    const timer = setTimeout(() => req.destroy(), 5000);
    try {
        for await (const chunk of req) {
            bytes += chunk.length;
            if (bytes > 32768)
                throw new ApiError(413, "request_too_large");
            chunks.push(chunk);
        }
        try {
            return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)));
        }
        catch {
            throw new ApiError(400, "invalid_input");
        }
    }
    finally {
        clearTimeout(timer);
    }
}
function strictQuery(url, allowed) {
    const seen = new Set();
    for (const [k] of url.searchParams) {
        if (!allowed.includes(k) || seen.has(k))
            throw new ApiError(400, "invalid_input");
        seen.add(k);
    }
}
export function createHandler(config, deps) {
    if (config.mode !== "cloud-staging" || deps.db.kind !== "postgres" || deps.identity.kind !== "local")
        throw new ApiError(503, "unavailable");
    const clock = deps.clock ?? Date.now, repo = repository(deps.db);
    function origin(req) {
        const value = req.headers.origin;
        const site = req.headers["sec-fetch-site"];
        let ref = false;
        try {
            ref = new URL(req.headers.referer ?? "").origin === config.origin;
        }
        catch {
            /* No untrusted fallback. */
        }
        if (value !== undefined
            ? value !== config.origin
            : site !== "same-origin" || (req.headers.referer !== undefined && !ref))
            throw new ApiError(403, "csrf_required");
        if (site && site !== "same-origin")
            throw new ApiError(403, "csrf_required");
    }
    function cursor(actor, id, after) {
        const value = Buffer.from(JSON.stringify({ actor, id, after, expires: clock() + 900000 })).toString("base64url");
        return value + "." + mac(config.key, "cursor:" + value);
    }
    function afterCursor(value, actor, id) {
        if (!value)
            return 0;
        if (value.length > 1024)
            throw new ApiError(400, "invalid_input");
        const [text, signature, ...extra] = value.split(".");
        if (extra.length ||
            !signature ||
            !equal(signature, mac(config.key, "cursor:" + text)))
            throw new ApiError(400, "invalid_input");
        try {
            const v = JSON.parse(Buffer.from(text, "base64url").toString("utf8"));
            if (v.actor !== actor ||
                v.id !== id ||
                !Number.isSafeInteger(v.after) ||
                v.after < 0 ||
                v.after > 2147483647 ||
                !Number.isFinite(v.expires) ||
                v.expires <= clock())
                throw Error();
            return v.after;
        }
        catch {
            throw new ApiError(400, "invalid_input");
        }
    }
    return async (req, res, verifiedClientIp) => {
        const requestId = randomBytes(12).toString("hex");
        let status = 503;
        res.setHeader("X-Request-ID", requestId);
        res.setHeader("Cache-Control", "no-store");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Referrer-Policy", "no-referrer");
        res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
        res.setHeader("Strict-Transport-Security", "max-age=31536000");
        function send(code, value) {
            status = code;
            res.statusCode = code;
            if (value !== undefined) {
                res.setHeader("Content-Type", "application/json; charset=utf-8");
                res.end(JSON.stringify(value));
            }
            else
                res.end();
        }
        try {
            const url = new URL(req.url ?? "/", config.origin), method = req.method ?? "GET", route = url.pathname;
            await deps.security.take("request-ip", verifiedClientIp);
            if (!route.startsWith("/api/v1/") || /%|\/\//.test(route))
                throw new ApiError(404, "not_found");
            if (route === "/api/v1/public/profile" && method === "GET") {
                strictQuery(url, []);
                return send(200, ok("PublicProfileEnvelope", await repo.publicProfile()));
            }
            const c = cookies(req.headers.cookie), raw = c[sessionCookie];
            if (raw !== undefined && !/^[a-f0-9]{64}$/.test(raw))
                throw new ApiError(401, "session_required");
            const hash = raw ? digest(raw) : "";
            const actor = async () => {
                if (!hash)
                    throw new ApiError(401, "session_required");
                const s = ok("AdminSession", await repo.session(hash));
                if (Date.parse(s.expiresAt) <= clock())
                    throw new ApiError(401, "session_required");
                return s;
            };
            const csrf = () => {
                origin(req);
                const header = req.headers["x-csrf-token"];
                if (!raw ||
                    typeof header !== "string" ||
                    !/^[a-f0-9]{64}$/.test(header) ||
                    !equal(header, mac(config.key, "session:" + raw)))
                    throw new ApiError(403, "csrf_required");
                return digest(header);
            };
            if (route === "/api/v1/auth/csrf" && method === "GET") {
                strictQuery(url, []);
                origin(req);
                let token;
                if (raw) {
                    await actor();
                    token = mac(config.key, "session:" + raw);
                }
                else {
                    const binding = newPre(config.key, clock());
                    res.setHeader("Set-Cookie", cookie(preCookie, binding, 300));
                    token = mac(config.key, "pre:" + binding);
                }
                return send(200, ok("Csrf", { csrfToken: token }));
            }
            if (route === "/api/v1/auth/login" && method === "POST") {
                strictQuery(url, []);
                origin(req);
                await deps.security.take("login-ip", verifiedClientIp);
                const binding = c[preCookie], header = req.headers["x-csrf-token"];
                if (!binding ||
                    !validPre(config.key, binding, clock()) ||
                    typeof header !== "string" ||
                    !equal(header, mac(config.key, "pre:" + binding)))
                    throw new ApiError(403, "csrf_required");
                const input = validateRequest("Login", await body(req));
                await deps.security.take("login-identity", mac(config.key, "identity:" + input.identity.toLowerCase()));
                const identity = await deps.identity.verify(input.identity, input.password);
                if (!identity) {
                    await repo.failed(mac(config.key, "failed:" + input.identity.toLowerCase()), requestId);
                    throw new ApiError(401, "invalid_credentials");
                }
                ok("Id", identity.id);
                if (!/^[1-9]\d{0,18}$/.test(identity.authVersion) ||
                    BigInt(identity.authVersion) > 9223372036854775807n ||
                    typeof identity.mfaVerified !== "boolean")
                    throw new ApiError(503, "unavailable");
                if (!await deps.security.claimBinding(mac(config.key, "used:" + binding)))
                    throw new ApiError(403, "csrf_required");
                const token = random(), csrfToken = mac(config.key, "session:" + token);
                const session = ok("AdminSession", await repo.issue({ ...identity, mfaVerified: false }, digest(token), digest(csrfToken), requestId));
                if (Date.parse(session.expiresAt) <= clock())
                    throw new ApiError(503, "unavailable");
                res.setHeader("Set-Cookie", [
                    cookie(sessionCookie, token, Math.min(28800, (Date.parse(session.expiresAt) - clock()) / 1000)),
                    cookie(preCookie, "", 0),
                ]);
                return send(200, session);
            }
            if (route === "/api/v1/auth/session" && method === "GET") {
                strictQuery(url, []);
                return send(200, await actor());
            }
            if (route === "/api/v1/auth/logout" && method === "POST") {
                strictQuery(url, []);
                const token = csrf();
                validateRequest("Empty", await body(req));
                try {
                    await actor();
                    await repo.revoke(hash, token, requestId);
                }
                finally {
                    res.setHeader("Set-Cookie", [
                        cookie(sessionCookie, "", 0),
                        cookie(preCookie, "", 0),
                    ]);
                }
                return send(204);
            }
            if (/^\/api\/v1\/public\/(documentation|bpid|portal-links|contact|social-links)$/.test(route) &&
                method === "GET")
                throw new ApiError(503, "extension_unavailable");
            if (!route.startsWith("/api/v1/admin/"))
                throw new ApiError(404, "not_found");
            const session = await actor();
            if (route === "/api/v1/admin/media/upload-intents")
                throw new ApiError(503, "extension_unavailable");
            if (route === "/api/v1/admin/content") {
                if (method === "GET") {
                    strictQuery(url, ["kind", "status", "limit", "cursor"]);
                    const kind = validate("Kind", url.searchParams.get("kind"));
                    if (kind !== "ikp-profile")
                        throw new ApiError(503, "extension_unavailable");
                    const filter = url.searchParams.get("status");
                    if (filter)
                        validate("Workflow", filter);
                    const limit = Number(url.searchParams.get("limit") ?? 20);
                    if (!Number.isInteger(limit) ||
                        limit < 1 ||
                        limit > 50 ||
                        url.searchParams.has("cursor"))
                        throw new ApiError(400, "invalid_input");
                    const list = ok("AdminProfileList", await repo.list(hash));
                    list.data = list.data
                        .filter((r) => !filter || r.workflow === filter)
                        .slice(0, limit);
                    return send(200, list);
                }
                if (method === "POST") {
                    strictQuery(url, []);
                    const token = csrf();
                    const value = await body(req);
                    validateRequest("CreateDraft", value);
                    if (value.kind !== "ikp-profile")
                        throw new ApiError(503, "extension_unavailable");
                    const input = validateRequest("ProfileDraft", value);
                    if (session.admin.role === "REVIEWER")
                        throw new ApiError(403, "forbidden");
                    return send(201, ok("AdminProfileEnvelope", await repo.create(hash, token, input.content, input.provenance, requestId)));
                }
            }
            const match = route.match(/^\/api\/v1\/admin\/content\/([a-f0-9-]+)(?:\/(history|submit|withdraw|review|publish|archive|restore))?$/);
            if (!match)
                throw new ApiError(404, "not_found");
            const id = validate("Id", match[1]), action = match[2];
            if (!action && method === "GET") {
                strictQuery(url, []);
                return send(200, ok("AdminProfileEnvelope", await repo.get(hash, id)));
            }
            if (action === "history" && method === "GET") {
                strictQuery(url, ["limit", "cursor"]);
                const limit = Number(url.searchParams.get("limit") ?? 20);
                if (!Number.isInteger(limit) || limit < 1 || limit > 50)
                    throw new ApiError(400, "invalid_input");
                const result = (await repo.history(hash, id, afterCursor(url.searchParams.get("cursor"), session.admin.id, id), limit));
                if (!result ||
                    !Array.isArray(result.data) ||
                    result.data.length > limit ||
                    (result.lastVersion !== null &&
                        (!Number.isInteger(result.lastVersion) || result.lastVersion < 1)))
                    throw new ApiError(503, "unavailable");
                return send(200, ok("History", {
                    data: result.data,
                    page: {
                        nextCursor: result.data.length === limit && result.lastVersion !== null
                            ? cursor(session.admin.id, id, result.lastVersion)
                            : null,
                    },
                }));
            }
            if (!action && method === "PATCH") {
                strictQuery(url, []);
                const token = csrf(), input = validateRequest("UpdateProfile", await body(req));
                if (session.admin.role === "REVIEWER")
                    throw new ApiError(403, "forbidden");
                return send(200, ok("AdminProfileEnvelope", await repo.update(hash, token, id, input.expectedRevision, input.content, input.provenance, requestId)));
            }
            if (action && action !== "history" && method === "POST") {
                strictQuery(url, []);
                const token = csrf(), value = await body(req);
                if (action === "review") {
                    const input = validateRequest("Review", value);
                    if (session.admin.role === "ADMIN_EDITOR")
                        throw new ApiError(403, "forbidden");
                    return send(200, ok("AdminProfileEnvelope", await repo.action(hash, token, id, input.expectedRevision, input.decision, input.note, input.checklist, requestId)));
                }
                const input = validateRequest("Action", value);
                // No trusted MFA provider is wired in this staging package.
                if (action === "publish") throw new ApiError(403, "forbidden");
                if ((["publish", "restore"].includes(action) &&
                    session.admin.role !== "SUPER_ADMIN") ||
                    (["submit", "withdraw"].includes(action) &&
                        session.admin.role === "REVIEWER"))
                    throw new ApiError(403, "forbidden");
                return send(200, ok("AdminProfileEnvelope", await repo.action(hash, token, id, input.expectedRevision, action, input.note, null, requestId)));
            }
            throw new ApiError(404, "not_found");
        }
        catch (error) {
            const e = error instanceof ContractError
                ? new ApiError(error.status, error.code === "request_too_large"
                    ? "request_too_large"
                    : "invalid_input")
                : databaseFailure(error);
            if (e.status === 401)
                res.setHeader("Set-Cookie", [
                    cookie(sessionCookie, "", 0),
                    cookie(preCookie, "", 0),
                ]);
            if (e.status === 429)
                res.setHeader("Retry-After", "60");
            send(e.status, ok("Error", { error: { code: e.code, requestId } }));
        }
        finally {
            try {
                deps.audit?.({ requestId, method: req.method ?? "UNKNOWN", status });
            }
            catch {
                /* Audit sink cannot reveal request credentials or change a committed RPC result. */
            }
        }
    };
}
