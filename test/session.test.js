const test = require('node:test');
const assert = require('node:assert');

const { resolve_login_policy, get_user_sessions, pick_sessions_to_kick } = require('../session');

/**
 * 构造一个最小的模块实例。
 */
function make_module (config) {
    return { config: config || {} };
}

/**
 * 构造一个最小的缓存实现，模拟 app.cache。
 * 值的存放方式与 redis 适配器一致（JSON 字符串），
 * 以便同时覆盖 memory-cache 与 redis 两种实现下都能正确解析。
 */
function make_cache (entries) {
    const store = new Map();
    const sets = new Map();
    let keysCalls = 0;

    Object.entries(entries || {}).forEach(([k, v]) => {
        store.set(k, JSON.stringify(v));
    });

    return {
        store: store,
        get: async (k) => {
            if (!store.has(k)) return null;

            try {
                return JSON.parse(store.get(k));
            } catch (_) {
                return null;
            }
        },
        put: async (k, v) => {
            store.set(k, JSON.stringify(v));
        },
        del: async (k) => {
            store.delete(k);
            sets.delete(k);
        },
        keys: async () => {
            keysCalls += 1;
            return Array.from(new Set([...store.keys(), ...sets.keys()]));
        },
        addSetMember: async (k, member) => {
            if (!sets.has(k)) sets.set(k, new Set());
            sets.get(k).add(String(member));
        },
        removeSetMember: async (k, member) => {
            const members = sets.get(k);
            if (!members) return;

            members.delete(String(member));
            if (!members.size) sets.delete(k);
        },
        getSetMembers: async (k) => Array.from(sets.get(k) || []),
        get keysCalls () {
            return keysCalls;
        },
        sets: sets,
    };
}

test('resolve_login_policy: 默认只允许一个并发登录', async () => {
    const m = make_module({ multiDevice: { max: 1 } });

    const p = await resolve_login_policy(m, { UserName: 'alice' });

    assert.strictEqual(p.max, 1);
    assert.strictEqual(p.onLimit, 'kickOldest');
});

test('resolve_login_policy: 未配置 multiDevice 时使用默认值', async () => {
    const m = make_module({});

    const p = await resolve_login_policy(m, { UserName: 'alice' });

    assert.strictEqual(p.max, 1);
    assert.strictEqual(p.onLimit, 'kickOldest');
});

test('resolve_login_policy: 按 UserName 覆盖 max', async () => {
    const m = make_module({ multiDevice: { max: 1, accounts: { 'alice': 3 } } });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 3);
});

test('resolve_login_policy: 按 PhoneNumber 覆盖 max', async () => {
    const m = make_module({ multiDevice: { max: 1, accounts: { '13800138000': 5 } } });

    assert.strictEqual((await resolve_login_policy(m, { PhoneNumber: '13800138000' })).max, 5);
});

test('resolve_login_policy: 用户名优先于手机号', async () => {
    const m = make_module({
        multiDevice: { max: 1, accounts: { 'alice': 3, '13800138000': 5 } },
    });

    const p = await resolve_login_policy(m, { UserName: 'alice', PhoneNumber: '13800138000' });

    assert.strictEqual(p.max, 3);
});

test('resolve_login_policy: 未命中账号配置时回落到 max', async () => {
    const m = make_module({ multiDevice: { max: 2, accounts: { 'alice': 3 } } });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'bob' })).max, 2);
});

test('resolve_login_policy: keepTokenAccounts 中的账号不限制登录数', async () => {
    const m = make_module({
        keepTokenAccounts: ['demo'],
        multiDevice: { max: 1 },
    });

    const p = await resolve_login_policy(m, { UserName: 'demo' });

    assert.ok(p.max > 1000);
});

test('resolve_login_policy: 账号级配置优先于 keepTokenAccounts', async () => {
    const m = make_module({
        keepTokenAccounts: ['demo'],
        multiDevice: { max: 1, accounts: { 'demo': 2 } },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'demo' })).max, 2);
});

test('resolve_login_policy: 账号级配置为 0 或负数时按 1 处理', async () => {
    const m = make_module({
        multiDevice: { max: 1, accounts: { 'alice': 0, 'bob': -5 } },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 1);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'bob' })).max, 1);
});

test('resolve_login_policy: 非数字配置值按 1 处理', async () => {
    const m = make_module({
        multiDevice: { max: 'abc', accounts: { 'alice': 'xyz' } },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'bob' })).max, 1);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 1);
});

test('resolve_login_policy: 小数配置值向下取整', async () => {
    const m = make_module({ multiDevice: { max: 1, accounts: { 'alice': 3.7 } } });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 3);
});

test('resolve_login_policy: max 可为函数，接收当前账号信息', async () => {
    const m = make_module({
        multiDevice: {
            max: (user) => user.Org === 'vip' ? 5 : 1,
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'a', Org: 'vip' })).max, 5);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'b', Org: 'normal' })).max, 1);
});

test('resolve_login_policy: max 函数可异步', async () => {
    const m = make_module({
        multiDevice: {
            max: async (user) => user.Org === 'vip' ? 5 : 1,
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'a', Org: 'vip' })).max, 5);
});

test('resolve_login_policy: 账号规则值可为函数，接收当前账号信息', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: {
                'alice': (user) => user.Org === 'vip' ? 5 : 2,
            },
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice', Org: 'vip' })).max, 5);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice', Org: 'normal' })).max, 2);
});

test('resolve_login_policy: 账号规则函数可返回 { max, onLimit }', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: {
                'alice': (user) => ({ max: 4, onLimit: 'reject' }),
            },
        },
    });

    const p = await resolve_login_policy(m, { UserName: 'alice' });

    assert.strictEqual(p.max, 4);
    assert.strictEqual(p.onLimit, 'reject');
});

test('resolve_login_policy: 账号规则为对象时逐项覆盖默认策略', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            onLimit: 'kickOldest',
            accounts: {
                'alice': { max: 4 },
            },
        },
    });

    const p = await resolve_login_policy(m, { UserName: 'alice' });

    assert.strictEqual(p.max, 4);
    assert.strictEqual(p.onLimit, 'kickOldest');
});

test('resolve_login_policy: accounts 可为数组，每项是一行', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: [
                { 'alice': 3 },
                { 'bob': 5 },
            ],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 3);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'bob' })).max, 5);
});

test('resolve_login_policy: 数组中的某一行可为函数，返回若干行', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: [
                { 'alice': 3 },
                () => ({ 'bob': 5, 'carol': 7 }),
            ],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'bob' })).max, 5);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'carol' })).max, 7);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 3);
});

test('resolve_login_policy: 行函数可返回数组，递归展开', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: [
                () => [{ 'alice': 3 }, { 'bob': 5 }],
            ],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 3);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'bob' })).max, 5);
});

test('resolve_login_policy: 行函数可接收当前账号信息与模块实例', async () => {
    let received = null;
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: [
                (user, mod) => {
                    received = { user, mod };
                    return { 'alice': 3 };
                },
            ],
        },
    });

    await resolve_login_policy(m, { UserName: 'alice' });

    assert.ok(received);
    assert.strictEqual(received.user.UserName, 'alice');
    assert.strictEqual(received.mod, m);
});

test('resolve_login_policy: 整个 accounts 也可为函数', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: (user) => ({ 'alice': user.Org === 'vip' ? 5 : 1 }),
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice', Org: 'vip' })).max, 5);
});

test('resolve_login_policy: 后面的行覆盖前面的行', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: [{ 'alice': 3 }, () => ({ 'alice': 5 })],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 5);
});

test('resolve_login_policy: 规则值为空时回落到全局默认', async () => {
    const m = make_module({
        multiDevice: { max: 9, accounts: { 'alice': null } },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 9);
});

test('resolve_login_policy: 用户名规则为空时继续匹配手机号', async () => {
    const m = make_module({
        multiDevice: { max: 1, accounts: { 'alice': null, '13800138000': 7 } },
    });

    const p = await resolve_login_policy(m, { UserName: 'alice', PhoneNumber: '13800138000' });

    assert.strictEqual(p.max, 7);
});

test('pick_sessions_to_kick: 未达上限时不踢任何会话', () => {
    // 本次登录占 1 个名额，已有会话最多保留 max-1 个
    const sessions = [{ token: 't1', loginAt: 1 }];

    assert.deepStrictEqual(pick_sessions_to_kick(sessions, 2), []);
    assert.deepStrictEqual(pick_sessions_to_kick(sessions, 3), []);
});

test('pick_sessions_to_kick: 上限为 1 时踢掉已有的会话', () => {
    const sessions = [
        { token: 't1', loginAt: 100 },
        { token: 't2', loginAt: 200 },
    ];

    const kicked = pick_sessions_to_kick(sessions, 1);

    assert.strictEqual(kicked.length, 2);
    assert.deepStrictEqual(kicked.map(s => s.token), ['t1', 't2']);
});

test('pick_sessions_to_kick: 超出上限时踢掉最早的若干个', () => {
    const sessions = [
        { token: 't1', loginAt: 100 },
        { token: 't2', loginAt: 200 },
        { token: 't3', loginAt: 300 },
        { token: 't4', loginAt: 400 },
    ];

    const kicked = pick_sessions_to_kick(sessions, 2);

    assert.strictEqual(kicked.length, 3);
    assert.deepStrictEqual(kicked.map(s => s.token), ['t1', 't2', 't3']);
});

test('pick_sessions_to_kick: 超出上限但数量相等时保留最新的会话', () => {
    const sessions = [
        { token: 't1', loginAt: 100 },
        { token: 't2', loginAt: 200 },
        { token: 't3', loginAt: 300 },
    ];

    const kicked = pick_sessions_to_kick(sessions, 3);

    assert.strictEqual(kicked.length, 1);
    assert.strictEqual(kicked[0].token, 't1');
});

test('pick_sessions_to_kick: 不修改传入的数组', () => {
    const sessions = [
        { token: 't2', loginAt: 200 },
        { token: 't1', loginAt: 100 },
    ];

    pick_sessions_to_kick(sessions, 1);

    assert.deepStrictEqual(sessions.map(s => s.token), ['t2', 't1']);
});

test('pick_sessions_to_kick: loginAt 缺失时按最早处理', () => {
    const sessions = [
        { token: 't1' },
        { token: 't2', loginAt: 200 },
    ];

    const kicked = pick_sessions_to_kick(sessions, 1);

    assert.strictEqual(kicked.length, 2);
    assert.strictEqual(kicked[0].token, 't1');
});

test('get_user_sessions: 只返回该账号的会话', async () => {
    const cache = make_cache({
        'token-a': { userId: 'u1', type: 'pwd', sid: 's1', loginAt: 100, ua: 'ua-a', deviceId: 'd1' },
        'token-b': { userId: 'u2', type: 'pwd', sid: 's2', loginAt: 200 },
        'token-c': { userId: 'u1', type: 'wx', sid: 's3', loginAt: 300 },
        'perm_ctrl_u1': { some: 'permission' },
    });

    const sessions = await get_user_sessions({ cache: cache, config: { cacheTimeout: 60000 } }, 'u1');

    assert.strictEqual(sessions.length, 2);
    assert.deepStrictEqual(sessions.map(s => s.token).sort(), ['token-a', 'token-c']);

    const a = sessions.find(s => s.token === 'token-a');
    assert.strictEqual(a.sid, 's1');
    assert.strictEqual(a.loginAt, 100);
    assert.strictEqual(a.ua, 'ua-a');
    assert.strictEqual(a.deviceId, 'd1');
});

test('get_user_sessions: 索引初始化后不再扫描全局缓存', async () => {
    const cache = make_cache({
        'token-a': { userId: 'u1', type: 'pwd', sid: 's1' },
        'token-b': { userId: 'u2', type: 'pwd', sid: 's2' },
    });

    await get_user_sessions({ cache: cache, config: { cacheTimeout: 60000 } }, 'u1');
    const keysCallsAfterInitialization = cache.keysCalls;
    await get_user_sessions({ cache: cache, config: { cacheTimeout: 60000 } }, 'u2');
    await get_user_sessions({ cache: cache, config: { cacheTimeout: 60000 } }, 'u1');

    assert.strictEqual(keysCallsAfterInitialization, 1);
    assert.strictEqual(cache.keysCalls, keysCallsAfterInitialization);
});

test('get_user_sessions: 清理索引中的过期令牌', async () => {
    const cache = make_cache({
        'token-a': { userId: 'u1', type: 'pwd' },
    });
    const app = { cache: cache, config: { cacheTimeout: 60000 } };
    const indexKey = 'account:sessions:v1:u1';

    await get_user_sessions(app, 'u1');
    await cache.del('token-a');

    assert.deepStrictEqual(await get_user_sessions(app, 'u1'), []);
    assert.deepStrictEqual(await cache.getSetMembers(indexKey), []);
});

test('get_user_sessions: 账号没有会话时返回空数组', async () => {
    const cache = make_cache({
        'token-a': { userId: 'u1', type: 'pwd' },
    });

    const app = { cache: cache, config: { cacheTimeout: 60000 } };

    assert.deepStrictEqual(await get_user_sessions(app, 'u2'), []);
    assert.deepStrictEqual(await get_user_sessions(app, null), []);
});

test('get_user_sessions: 缓存为空时返回空数组', async () => {
    const cache = make_cache({});

    assert.deepStrictEqual(await get_user_sessions({ cache: cache, config: { cacheTimeout: 60000 } }, 'u1'), []);
});

test('resolve_login_policy: rules 中第一条返回非 undefined 的规则生效', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            rules: [
                () => undefined,
                () => 3,
                () => 9,
            ],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 3);
});

test('resolve_login_policy: rules 全部不匹配时回落到全局 max', async () => {
    const m = make_module({
        multiDevice: {
            max: 2,
            rules: [
                (user) => user.Org === 'vip' ? 5 : undefined,
            ],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice', Org: 'normal' })).max, 2);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice', Org: 'vip' })).max, 5);
});

test('resolve_login_policy: accounts 优先于 rules', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: { 'alice': 3 },
            rules: [() => 8],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 3);
});

test('resolve_login_policy: accounts 未命中时才走 rules', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: { 'alice': 3 },
            rules: [() => 8],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'bob' })).max, 8);
});

test('resolve_login_policy: rules 可返回 { max, onLimit }', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            onLimit: 'kickOldest',
            rules: [() => ({ max: 6, onLimit: 'reject' })],
        },
    });

    const p = await resolve_login_policy(m, { UserName: 'alice' });

    assert.strictEqual(p.max, 6);
    assert.strictEqual(p.onLimit, 'reject');
});

test('resolve_login_policy: rules 只返回 onLimit 时沿用全局 max', async () => {
    const m = make_module({
        multiDevice: {
            max: 4,
            rules: [() => ({ onLimit: 'reject' })],
        },
    });

    const p = await resolve_login_policy(m, { UserName: 'alice' });

    assert.strictEqual(p.max, 4);
    assert.strictEqual(p.onLimit, 'reject');
});

test('resolve_login_policy: rules 可为异步函数', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            rules: [
                async (user) => user.Org === 'vip' ? 5 : undefined,
            ],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'a', Org: 'vip' })).max, 5);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'a', Org: 'normal' })).max, 1);
});

test('resolve_login_policy: rules 接收模块实例，可访问应用资源', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            rules: [(user, mod) => mod.config['vipOrg'] === user.Org ? 7 : undefined],
        },
        vipOrg: 'vip',
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'a', Org: 'vip' })).max, 7);
});

test('resolve_login_policy: keepTokenAccounts 优先于 rules', async () => {
    const m = make_module({
        keepTokenAccounts: ['demo'],
        multiDevice: {
            max: 1,
            rules: [() => 5],
        },
    });

    assert.ok((await resolve_login_policy(m, { UserName: 'demo' })).max > 1000);
});

test('resolve_login_policy: rules 非法值按 1 处理', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            rules: [() => 'abc'],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 1);
});

test('resolve_login_policy: rules 未配置时不影响原有行为', async () => {
    const m = make_module({
        multiDevice: { max: 3, accounts: { 'alice': 5 } },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 5);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'bob' })).max, 3);
});

test('resolve_login_policy: rules 只写一条规则（非数组）也可以生效', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            rules: (user) => user.Org === 'vip' ? 5 : undefined,
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'a', Org: 'vip' })).max, 5);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'a', Org: 'normal' })).max, 1);
});

test('resolve_login_policy: accounts 为数组时按行展开', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: [{ 'alice': 3 }, { 'bob': 4 }],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 3);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'bob' })).max, 4);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'carol' })).max, 1);
});

test('resolve_login_policy: accounts 为函数时返回的对象会被展开', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: () => ({ 'alice': 3 }),
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 3);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'bob' })).max, 1);
});

test('resolve_login_policy: accounts 为函数时返回的数组会被展开', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: () => [{ 'alice': 3 }, { 'bob': 4 }],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 3);
    assert.strictEqual((await resolve_login_policy(m, { UserName: 'bob' })).max, 4);
});

test('resolve_login_policy: accounts 为对象时不复制整张表，也不会被误改', async () => {
    const accounts = { 'alice': 3 };

    const m = make_module({ multiDevice: { max: 1, accounts: accounts } });

    await resolve_login_policy(m, { UserName: 'alice' });
    await resolve_login_policy(m, { UserName: 'bob' });

    assert.deepStrictEqual(accounts, { 'alice': 3 });
});

test('resolve_login_policy: 账号名与原型属性同名时不会误命中', async () => {
    const m = make_module({ multiDevice: { max: 1, accounts: {} } });

    const p = await resolve_login_policy(m, { UserName: 'toString' });

    assert.strictEqual(p.max, 1);
});

test('resolve_login_policy: accounts 只配置 onLimit 时不再走 rules', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: { 'alice': { onLimit: 'reject' } },
            rules: [() => 5],
        },
    });

    const p = await resolve_login_policy(m, { UserName: 'alice' });

    assert.strictEqual(p.max, 1);
    assert.strictEqual(p.onLimit, 'reject');
});

test('resolve_login_policy: rules 返回 false 视为不匹配，继续下一条', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            rules: [
                (user) => user.Org === 'vip' ? false : undefined,
                () => 6,
            ],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'a', Org: 'vip' })).max, 6);
});

test('resolve_login_policy: accounts 值为 false 视为未配置', async () => {
    const m = make_module({
        multiDevice: {
            max: 1,
            accounts: { 'alice': false },
            rules: [() => 5],
        },
    });

    assert.strictEqual((await resolve_login_policy(m, { UserName: 'alice' })).max, 5);
});
