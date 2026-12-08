import { validate } from "../contracts/validation.js";
import { verifyPassword, ApiError } from "./security.js";
export function localIdentity(db) {
    return {
        kind: "local",
        async verify(identity, password) {
            const row = await db.query("auth", "select ikp_cms_v1.credentials_for_login($1::text)", [identity.toLowerCase()]);
            let id, version, hash = null;
            if (row !== null) {
                const r = row;
                if (typeof r.id !== "string" ||
                    typeof r.passwordHash !== "string" ||
                    !/^[1-9]\d{0,18}$/.test(String(r.authVersion)) ||
                    (typeof r.authVersion === "number" &&
                        !Number.isSafeInteger(r.authVersion)))
                    throw new ApiError(503, "unavailable");
                id = validate("Id", r.id);
                version = String(r.authVersion);
                hash = r.passwordHash;
            }
            const ok = await verifyPassword(password, hash);
            return ok && id && version
                ? { id, authVersion: version, mfaVerified: false }
                : null;
        },
    };
}
export const unconfiguredIdentity = {
    kind: "unconfigured",
    async verify() {
        throw new ApiError(503, "unavailable");
    },
};
export function repository(db) {
    return {
        session: (hash) => db.query("api", "select ikp_cms_v1.session_info($1::text)", [hash]),
        issue: (i, hash, csrf, request) => db.query("auth", "select ikp_cms_v1.issue_session($1::uuid,$2::bigint,$3::text,$4::text,$5::text,$6::boolean)", [i.id, i.authVersion, hash, csrf, request, String(i.mfaVerified)]),
        revoke: (hash, csrf, request) => db.query("api", "select jsonb_build_object('ok',ikp_cms_v1.revoke_session($1::text,$2::text,$3::text) is null)", [hash, csrf, request]),
        failed: (identityDigest, request) => db.query("auth", "select jsonb_build_object('ok',ikp_cms_v1.login_failed($1::text,$2::text) is null)", [identityDigest, request]),
        list: (hash) => db.query("api", "select ikp_cms_v1.list_profiles($1::text)", [hash]),
        get: (hash, id) => db.query("api", "select ikp_cms_v1.get_profile($1::text,$2::uuid)", [
            hash,
            id,
        ]),
        create: (hash, csrf, content, sources, request) => db.query("api", "select ikp_cms_v1.create_profile($1::text,$2::text,$3::jsonb,$4::jsonb,$5::text)", [hash, csrf, JSON.stringify(content), JSON.stringify(sources), request]),
        update: (hash, csrf, id, revision, content, sources, request) => db.query("api", "select ikp_cms_v1.update_profile($1::text,$2::text,$3::uuid,$4::integer,$5::jsonb,$6::jsonb,$7::text)", [
            hash,
            csrf,
            id,
            String(revision),
            JSON.stringify(content),
            JSON.stringify(sources),
            request,
        ]),
        action: (hash, csrf, id, revision, action, note, checklist, request) => db.query("api", "select ikp_cms_v1.profile_action($1::text,$2::text,$3::uuid,$4::integer,$5::text,$6::text,$7::jsonb,$8::text)", [
            hash,
            csrf,
            id,
            String(revision),
            action,
            note,
            JSON.stringify(checklist),
            request,
        ]),
        history: (hash, id, after, limit) => db.query("api", "select ikp_cms_v1.profile_history($1::text,$2::uuid,$3::integer,$4::integer)", [hash, id, String(after), String(limit)]),
        publicProfile: () => db.query("reader", "select ikp_cms_v1.public_profile()", []),
    };
}
export function databaseFailure(error) {
    if (error instanceof ApiError)
        return error;
    const code = error?.code;
    const mapping = {
        "28000": [401, "session_required"],
        "42501": [403, "forbidden"],
        P0002: [404, "not_found"],
        "40001": [409, "revision_conflict"],
        "23505": [409, "state_conflict"],
        "55000": [409, "state_conflict"],
        "22023": [400, "invalid_input"],
        "23514": [400, "invalid_input"],
    };
    const [status, name] = mapping[code ?? ""] ?? [503, "unavailable"];
    return new ApiError(status, name);
}
