/**
 * 多端登录（会话）相关工具。
 *
 * 约定：
 *   - 一次登录 = 一个独立的 token，其缓存项中同时保存会话信息（sid/loginAt/ua/deviceId）；
 *   - 账号的在线会话列表由缓存中 userId 匹配的项推导，不存在第二份状态；
 *   - 会话有效期与 token 一致（app.config['cacheTimeout']）。
 *
 * 配置支持函数形式（详见 index.js 中 multiDevice 的说明）：
 *   - 需要账号上下文的配置项可以写成函数，调用时传入 (user, m)：
 *     user 为当前账号，m 为模块实例（可经 m.app 访问数据库等）；
 *   - 函数可以是异步的。
 */

/** 不限制并发登录数时使用的值。 */
const UNLIMITED = Number.MAX_SAFE_INTEGER;
const INDEX_READY_KEY = 'account:sessions:v1:ready';
const indexInitializations = new WeakMap();

function get_index_key (id) {
    return `account:sessions:v1:${encodeURIComponent(String(id))}`;
}

async function backfill_session_index (app) {
    if (await app.cache.get(INDEX_READY_KEY)) return;

    // Existing tokens predate the index, so migrate them once before indexed reads.
    const cacheKeys = await app.cache.keys();
    const sessionsByUser = new Map();

    for (const token of cacheKeys || []) {
        const value = await app.cache.get(token);
        if (!value || !value.userId) continue;

        const indexKey = get_index_key(value.userId);
        if (!sessionsByUser.has(indexKey)) sessionsByUser.set(indexKey, []);
        sessionsByUser.get(indexKey).push(token);
    }

    for (const [indexKey, tokens] of sessionsByUser) {
        for (const token of tokens) {
            await app.cache.addSetMember(indexKey, token, app.config['cacheTimeout']);
        }
    }

    await app.cache.put(INDEX_READY_KEY, true);
}

async function ensure_session_index (app) {
    if (await app.cache.get(INDEX_READY_KEY)) return;

    let initialization = indexInitializations.get(app);
    if (!initialization) {
        initialization = backfill_session_index(app);
        indexInitializations.set(app, initialization);
    }

    try {
        await initialization;
    } finally {
        if (indexInitializations.get(app) === initialization) {
            indexInitializations.delete(app);
        }
    }
}

/**
 * 求值一个配置项：函数则调用，否则取原值。
 *
 * @param {*} value 配置值
 * @param {Object} user 当前账号
 * @param {Object} m 模块实例
 * @returns {Promise<*>} 配置项的值
 */
async function eval_config (value, user, m) {
    return typeof value === 'function' ? await value(user, m) : value;
}

/**
 * 归一化并发登录数：小于 1 或非数字的值按 1 处理。
 *
 * @param {*} value 配置值
 * @returns {Number} 合法的并发登录数
 */
function normalize_max (value) {
    const n = Number(value);

    return Number.isFinite(n) && n >= 1 ? Math.floor(n) : 1;
}

/**
 * 把一条规则应用到策略上。
 *
 * 规则值可以是数字（只覆盖 max），也可以是 { max, onLimit }（逐项覆盖）。
 *
 * @param {Object} policy 待填充的策略
 * @param {*} value 规则值
 */
function apply_policy (policy, value) {
    if (typeof value === 'object' && value !== null) {
        if (value.max !== undefined) policy.max = normalize_max(value.max);
        if (value.onLimit !== undefined) policy.onLimit = value.onLimit;
    }
    else {
        policy.max = normalize_max(value);
    }
}

/**
 * 把 accounts 配置展开为 { 账号标识: 规则 } 形式的账号规则表。
 *
 * accounts 支持两种写法：
 *   - 对象：{ 'alice': 3, 'bob': fn }，每个键是一条账号规则；
 *   - 数组：[{ 'alice': 3 }, fn]，数组元素是一行（键为账号名，值为该账号的规则），
 *     也可以是函数，函数返回的对象/数组会继续被展开为账号规则。
 *
 * 规则里的值本身也可以是函数，见 eval_config 的说明。
 * 值为 undefined / null / false 时视为该账号没有配置规则。
 * 多个行命中同一个账号时，后面的行覆盖前面的。
 *
 * @param {*} accounts accounts 配置
 * @param {Object} user 当前账号
 * @param {Object} m 模块实例
 * @returns {Promise<Object>} 账号标识 -> 规则
 */
async function expand_account_rules (accounts, user, m) {
    // 已经是 { 账号: 规则 } 的对象形式，无需展开（避免每次登录都复制一遍大配置）
    if (accounts && typeof accounts === 'object' && !Array.isArray(accounts)) {
        return accounts;
    }

    const rules = {};

    const nodes = Array.isArray(accounts) ? accounts : [accounts];

    for (const node of nodes) {
        // 函数行：返回值继续按行展开
        const row = typeof node === 'function' ? await eval_config(node, user, m) : node;

        if (!row) continue;

        if (Array.isArray(row)) {
            const more = await expand_account_rules(row, user, m);
            Object.assign(rules, more);
            continue;
        }

        if (typeof row !== 'object') continue;

        // 一行：键为账号名，值为该账号的规则
        Object.assign(rules, row);
    }

    return rules;
}

/**
 * 判断一条规则的返回值是否表示"未匹配"。
 *
 * 规则返回 undefined / null / false 时视为未匹配，继续尝试下一条规则。
 *
 * @param {*} value 规则返回值
 * @returns {Boolean} 是否未匹配
 */
function is_no_match (value) {
    return value === undefined || value === null || value === false;
}

/**
 * 解析账号的登录策略：允许的并发登录数，以及超出时的处理方式。
 *
 * 取值优先级（高优先级命中后不再往下看）：
 *   1. accounts   - 具名账号规则，按用户名/手机号精确匹配
 *   2. keepTokenAccounts - 既有配置，这些账号不限制登录数
 *   3. rules      - 条件规则，按顺序执行，第一条返回非 undefined 的生效
 *   4. 全局 max / onLimit 兜底
 *
 * @param {Object} m 模块实例
 * @param {Object} user 当前账号
 * @returns {Promise<Object>} { max, onLimit }
 */
async function resolve_login_policy (m, user) {
    const md = m.config['multiDevice'] || {};

    const policy = {
        max: undefined,
        onLimit: undefined,
    };

    // 是否已由高优先级配置命中
    let matched = false;

    // 1. 具名账号规则
    const accounts = await expand_account_rules(md['accounts'], user, m);

    for (const key of [user && user.UserName, user && user.PhoneNumber]) {
        if (!key) continue;

        if (!Object.prototype.hasOwnProperty.call(accounts, key)) continue;

        const value = await eval_config(accounts[key], user, m);

        // 该标识没有配置具体规则，继续看下一个标识
        if (is_no_match(value)) continue;

        apply_policy(policy, value);

        matched = true;

        break;
    }

    // 2. 兼容既有配置：keepTokenAccounts 中的账号不限制登录数
    if (!matched) {
        const keep = (await eval_config(m.config['keepTokenAccounts'], user, m)) || [];
        const names = Array.isArray(keep) ? keep : [];
        const isKeep = (user && user.UserName && names.indexOf(user.UserName) >= 0) ||
            (user && user.PhoneNumber && names.indexOf(user.PhoneNumber) >= 0);

        if (isKeep) {
            policy.max = UNLIMITED;

            matched = true;
        }
    }

    // 3. 条件规则，按顺序执行，第一条返回非 undefined 的生效
    if (!matched) {
        // rules 正常写法是数组，但也允许只写一条规则
        const rules = md['rules'];
        const list = Array.isArray(rules) ? rules : (rules ? [rules] : []);

        for (const rule of list) {
            const value = await eval_config(rule, user, m);

            if (is_no_match(value)) continue;

            apply_policy(policy, value);

            break;
        }
    }

    // 4. 全局兜底
    if (policy.max === undefined) {
        policy.max = normalize_max(await eval_config(md['max'], user, m));
    }

    if (policy.onLimit === undefined) {
        policy.onLimit = (await eval_config(md['onLimit'], user, m)) || 'kickOldest';
    }

    return policy;
}

/**
 * 取出某账号当前所有有效的登录会话。
 *
 * @param {Object} app 应用实例
 * @param {String} id 账号 id
 * @returns {Promise<Array>} 会话列表
 */
async function get_user_sessions (app, id) {
    const sessions = [];

    if (!id) return sessions;

    await ensure_session_index(app);
    const indexKey = get_index_key(id);
    const tokens = await app.cache.getSetMembers(indexKey);

    for (const token of tokens) {
        const value = await app.cache.get(token);

        if (!value || value.userId !== id) {
            await app.cache.removeSetMember(indexKey, token);
            continue;
        }

        sessions.push({
            token: token,
            sid: value.sid,
            deviceId: value.deviceId,
            ua: value.ua,
            loginAt: value.loginAt || 0,
        });
    }

    return sessions;
}

async function add_user_session (app, id, token) {
    if (!id || !token) return;

    await ensure_session_index(app);
    const indexKey = get_index_key(id);
    await app.cache.addSetMember(indexKey, token, app.config['cacheTimeout']);
}

async function remove_user_session (app, id, token) {
    if (!id || !token) return;

    await app.cache.removeSetMember(get_index_key(id), token);
}

async function clear_user_sessions (app, id) {
    if (!id) return;

    await app.cache.del(get_index_key(id));
}

/**
 * 计算超出并发登录上限时需要踢掉的会话。
 *
 * 入参 otherSessions 为本次登录之外、该账号已有的其它会话
 * （本次请求携带的旧令牌会被替换，不计入其中）。
 * 本次登录会占用一个名额，因此已有的其它会话最多只能保留 maxLogins - 1 个，
 * 多出来的按登录时间从早到晚踢掉。
 *
 * @param {Array} otherSessions 该账号本次登录之外的已有会话
 * @param {Number} maxLogins 允许的并发登录数
 * @returns {Array} 需要被踢掉的会话
 */
function pick_sessions_to_kick (otherSessions, maxLogins) {
    // 本次登录占用一个名额，留给其它会话的名额为 maxLogins - 1
    const keep = maxLogins - 1 > 0 ? maxLogins - 1 : 0;

    if (otherSessions.length <= keep) return [];

    const sorted = otherSessions.slice().sort((a, b) => (a.loginAt || 0) - (b.loginAt || 0));

    return sorted.slice(0, otherSessions.length - keep);
}

module.exports = {
    resolve_login_policy,
    get_user_sessions,
    add_user_session,
    remove_user_session,
    clear_user_sessions,
    pick_sessions_to_kick,
};