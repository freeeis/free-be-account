// 三种方式注册，简单用户名密码，不需要验证，只要不重复即可
// 手机号注册，验证码
// 邮箱注册，验证

// nodemailer send email
var svgCaptcha = require('svg-captcha');
const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const {v1: uuidv1, v4: uuidv4} = require('uuid');
const { RedisStore } = require("connect-redis");
const session = require("express-session");

const crypto = require("./crypto");
const loginSessions = require('./session');
const { clearPermission, getPermissionPathList, verifyPassword, encryptPwd } = require('./utils');
const { AccountAuditStatus } = require('./enum');
const sms = require('./sms');
const wx = require('./platforms/wx/index');

const eis = {};

try {
    Object.assign(eis, require('../../global.js').eis);
} catch (err) {
    console.log('No global eis found!');
}

let __app_service_list_saved = false;
let __saved_service_list;

const __getServiceList = async (res, filter, scopeFilter) => {
    // add app.serviceList into db if not yet
    if (!__app_service_list_saved) {
        await res.app.modules.account.utils.saveServiceList(res.app);
    } else if (!filter) {
        return __saved_service_list;
    }

    const allPerms = await res.app.models.permission.find(filter ? { ...filter, Enabled: true } : { Enabled: true }).lean();

    const permList = {};
    if (allPerms && allPerms.length > 0) {
        // create permission object
        allPerms.forEach(doc => {
            if (!doc.Path) return;

            const pathList = doc.Path.split('/');
            let permo = permList;
            for (let i = 0; i < pathList.length; i += 1) {
                const pl = pathList[i];
                if (!pl) continue;
                permo[pl] = permo[pl] || {};
                permo = permo[pl];

                if (i >= pathList.length - 1) {
                    Object.assign(permo, {
                        Title: doc.Title,
                        Description: doc.Description,
                        Index: doc.Index,
                    },
                    ((doc.Scope || []).length <= 0) ? {} : {
                        Scope: doc.Scope.map(sc => {
                            const dso = res.app.getContainerContent('DataScope').find(ds => ds.Name === sc.Name);

                            if (!dso) {
                                return {};
                            }
                            
                            // the final scope options
                            let scopeOptions = [];

                            if (!scopeFilter) {
                                scopeOptions = dso.Options;
                            } else {
                                // get the scope filter of the current doc
                                const scopeFilterOfTheCurrentDoc = (scopeFilter && scopeFilter[doc.Path]) || {};
                                // get the option level of the filter
                                const filterOptionValue = scopeFilterOfTheCurrentDoc[sc.Name] || dso.Default;
                                const filterOption = dso.Options.find(o => o.Value === filterOptionValue);

                                if (filterOption && (filterOption.Level !== void 0)) {
                                    scopeOptions = dso.Options.filter(o => (o.Level !== void 0) && (o.Level <= filterOption.Level));
                                }
                            }

                            return {
                                Label: dso.Label || '',
                                Field: `${sc.Name}`,
                                Type: dso.Component || 'Select',
                                Options: scopeOptions || [],
                                Multiple: dso.Multiple || false,
                            };
                        }),
                    })
                }
            }
        })
    }

    if (!filter && !__app_service_list_saved) {
        __saved_service_list = permList;
        __app_service_list_saved = true;
    }

    return permList;
}

/**
 * 检验接口调用权限。
 *
 * @param app
 * @param user_permission
 * @param api_path
 * @returns {boolean}
 */
const verify_api_permission = async (app, mdl, user, api_path) => {
    const service_list = await __getServiceList({ app });
    if (!service_list || Object.keys(service_list).length <= 0) return false;

    // give any other modules a chance to control user permission.
    const cachedPerm = await app.cache.get(`perm_ctrl_${user.id}`);
    if(cachedPerm) {
        user.Permission = cachedPerm;
    } else {
        const permControlList = app.getContainerContent('PermissionControl');
        for (let i = 0; i < permControlList.length; i += 1) {
            const pc = permControlList[i];
    
            if(typeof pc === 'function') {
                await pc(user);
            }
        }

        app.cache.put(`perm_ctrl_${user.id}`, user.Permission);
    }

    const user_permission = user ? user.Permission : {};

    if (user_permission === '*') return true;

    if (!service_list) return false;
    if (!user_permission) return false;

    // hooks from other modules
    const customizedList = ((mdl.config && mdl.config['customizeControlList']) || []);
    for (let i = 0; i < customizedList.length; i += 1) {
        const cl = customizedList[i];

        if (typeof cl !== 'object') continue;
        if (!cl.pattern || !cl.replace) continue;

        if (typeof cl.pattern === 'string')
            api_path = api_path.replace(cl.pattern, cl.replace);

        if (typeof cl.pattern === 'object')
            api_path = api_path.replace(new RegExp(cl.pattern), cl.replace);
    }

    const qIndex = api_path.indexOf('?')
    if (qIndex > 0) api_path = api_path.substr(0, qIndex)
    if (api_path.startsWith('/api/')) api_path = api_path.slice('/api/'.length);
    if (api_path.startsWith('api/')) api_path = api_path.slice('api/'.length);
    const api_service_list = api_path.split('/');
    let service = service_list;
    let user_service = typeof user_permission === 'string' ? JSON.parse(user_permission.replace(/'/g, '"')) : user_permission;

    // check permission
    for (let i = 0; i < api_service_list.length; ++i) {
        const api_service = api_service_list[i];

        if (api_service !== '') {
            if (service[api_service]) {
                if (!user_service[api_service]) {
                    return false;
                }

                service = service[api_service];
                user_service = user_service[api_service];
            }
            else {
                return true;
            }
        }
    }

    return true; // TODO: secure enough??
}


async function clear_cache_token_by_user_id (app, id) {
    if (!id) return;

    const cacheKeys = await app.cache.keys();
    if (cacheKeys && cacheKeys.length) {
        for (let i = 0; i < cacheKeys.length; i += 1) {
            const k = cacheKeys[i];

            let value = await app.cache.get(k);
            if (value && value.userId && value.userId === id)
                await app.cache.del(k);
        }
    }

    await loginSessions.clear_user_sessions(app, id);
}

async function generate_new_access_token_pwd (app, userId, oldToken, keepToken = '', isWx = false) {
    let uuid = keepToken || uuidv1();

    // remove the old one from cache
    await app.cache.del(oldToken);
    // cache.del(oldToken);
    await clear_cache_token_by_user_id(app, userId);

    // add the new one to the cache
    // 令牌即会话，因此同时记录会话信息
    await app.cache.put(uuid, { userId: userId, type: isWx ? 'wx' : 'pwd', sid: uuidv4(), loginAt: Date.now() }, app.config['cacheTimeout']);
    await loginSessions.add_user_session(app, userId, uuid);
    // cache.put(uuid, { userId: userId, type: 'pwd' }, app.config['cacheTimeout']);

    return uuid;
}

module.exports = (app) => ({
    sms: sms(app),
    AccountAuditStatus,
    config: {
        routeRoot: 'account',
        asRouteService: true,

        dependencies: [
            'core-modules'
        ],
        
        defaultPassword: '12345678',
        subAccountsHaveSameDateScope: true,
        subAccountsHaveSubAccountsPermission: false,

        accountRequireAudit: true,
        accountDefaultPermissions: {},
        accountDefaultPassword: '12345678',
        accountDefaultPasswordRandom: false,
        accountDefaultPasswordRandomLength: 6,

        autoCreateNewUser: false,
        recoverNoSamePwd: false,

        // accountDefaultPermissions: [
        //     // could from system config
        //     // {
        //     //     condition: {},
        //     //     permission: {}
        //     // }
        // ],
        whiteList: [],
        userWhiteList: [],
        customizeControlList: [],
        keepTokenAccounts: ['demo'],

        // 多端登录（多会话）配置
        //
        // 取值优先级（高优先级命中后不再往下看）：
        //   accounts（具名账号） > keepTokenAccounts（既有配置，不限登录数）
        //   > rules（条件规则） > 全局 max 兜底
        //
        // 以下配置项都可以写成函数，调用时传入 (user, m)：
        //   user - 当前账号对象（UserName/PhoneNumber/Org/Profile 等）
        //   m    - 模块实例（可经 m.app 访问数据库等）
        // 函数可以是异步的，返回值会被当作对应的配置值使用。
        multiDevice: {
            // 默认允许的并发登录数（会话数）。1 表示后登录踢掉先登录，与单设备登录行为一致
            max: 1,
            // 按账号覆盖。键为 UserName 或 PhoneNumber，值为该账号的规则：
            //   数字   - 该账号允许的并发登录数
            //   对象   - { max, onLimit }，逐项覆盖默认策略
            //   函数   - (user, m) => 数字 | { max, onLimit }，按当前账号动态决定
            //
            // accounts 也可以写成数组，每一项是一行（键为账号名，值为该账号的规则）；
            // 某一行也可以是函数，返回的对象/数组会继续展开为账号规则。
            accounts: {
                // 'admin': 3,
                // '13800138000': 5,
                // 'vip': (user, m) => user.Org === 'vip' ? 5 : 1,
            },
            // 条件规则，按顺序执行，第一条返回非 undefined 的生效：
            //   返回 undefined - 不匹配，继续下一条
            //   返回数字       - 该账号允许的并发登录数
            //   返回 { max, onLimit } - 逐项覆盖默认策略
            // 用它表达按业务条件动态决定的规则，无需枚举账号。
            rules: [
                // (user, m) => user.Org === 'orgY' ? { max: 10 } : undefined,
                // (user, m) => user.Org === 'orgX' ? { max: 5 } : undefined,
            ],
            // 超过上限时的处理方式：
            //   kickOldest - 踢掉最早的会话，让本次登录生效（默认）
            //   reject     - 拒绝本次登录，已有的会话全部保留
            onLimit: 'kickOldest',
            // 客户端可上报的设备标识请求头（可选），不影响登录判定
            deviceHeader: 'x-device-id',
        },

        strategy: 'local',
        defaultAccountName: 'admin',
        defaultAccountPwd: 'adminadmin',
        pwdEncryptMethod: ['sha1', 'bcrypt', 'md5'],
        desKey: 'eis,is,s,2020',

        // force to reset password period (days). 0 to disable
        forceResetPwd: 0,

        dataScopes: [],
        permissionControls: [],
        smsFormat: '6n',
        captcha: {
            cache: 5 * 60 * 1000,
            login: false,
            register: false,
            recover: false,
            ignoreCase: true,
            options: {},
        },

        permFields: [
            {
                Type: 'Category',
                Label: '权限定义信息',
            },
            {
                Name: 'Index',
                Label: '排序号',
                Type: 'Number',
            },
            {
                Name: 'Name',
                Label: '数据名称',
                Type: 'String',
            },
            {
                Name: 'Title',
                Label: '显示名称',
                Type: 'String',
            },
            {
                Name: 'Description',
                Label: '说明',
                Type: 'Text',
            },
        ],
        
        infoStepsDefinition: [
            {
                Name: '用户信息',
                Index: 1,
                Description: [{ Status: '1', Description: '已填写' }, { Status: '-1', Description: '未填写' }, { Status: '0', Description: '未填写' }],
                Actions: [
                    {
                        Label: '保存',
                        Action: 'save',
                    },
                    {
                        Label: '提交审核',
                        Action: 'submit',
                    },
                    {
                        Label: '修改',
                        Action: 'edit',
                    },
                ],
                Fields: [
                    {
                        Type: 'Category',
                        Label: '账号信息',
                    },
                    {
                        Type: 'String',
                        Label: '登录手机号',
                        Name: 'PhoneNumber',
                        Index: 1,
                        ReadOnly: true,
                    },
                    {
                        Type: 'Category',
                        Label: '用户信息',
                    },
                    {
                        Type: 'String',
                        Label: '姓名',
                        Name: 'Profile.Name',
                        Index: 1,
                    },
                    {
                        Type: 'String',
                        Label: '昵称',
                        Name: 'Profile.NickName',
                        Index: 2,
                    },
                    {
                        Type: 'String',
                        Label: '邮箱',
                        Name: 'Profile.Email',
                        Index: 3,
                        Rules: ['validatorEmail'],
                    },
                    {
                        Type: 'String',
                        Label: '职务',
                        Name: 'Profile.Title',
                        Index: 4,
                        Rules: ['validatorOnlyCC'],
                    },
                    {
                      Name: 'Profile.Avatar',
                      Type: 'Image',
                      Label: '头像',
                    },
                ],
            },
        ],

        sms: {
            platform: '',
            keys: {}
        },
    },
    data: {
        account: {
            // account could have sub accounts
            Parent: { type: 'ID', refer: 'account' },

            // local login user name and password
            PhoneNumber: { type: 'String', unique: true, sparse: true },
            UserName: { type: 'String', unique: true, sparse: true },
            Password: { type: 'String' },

            // 3rd party login token
            Secret: { type: 'String', unique: true, sparse: true },

            // more info saved in profile
            Profile: { type: 'Object' },

            Enabled: { type: 'Boolean', default: true },

            PwdUpdatedAt: { type: 'Date' },

            Permission: { type: 'Object', default: {} },

            // Audit status
            Status: { type: 'String' },

            Org: { type: 'ID', refer: 'organization' },

            Labels: { type: 'Array', default: [] }
        },

        organization: {
            Parent: { type: 'ID', refer: 'organization' },
            Name: { type: 'String', required: true },
            Description: { type: 'String' },
            Index: { type: 'Number', required: true },
            IsVirtual: { type: 'Boolean', default: false },
            Profile: { type: 'Object', default: {} },

            Permission: { type: 'Object', default: {} },
        },

        permission: {
            Parent: { type: "ID", refer: 'permission' },
            Name: { type: 'String' },
            Title: { type: 'String' },
            Description: { type: 'String' },
            Path: { type: 'String', unique: true },
            Index: { type: 'Number', required: true },
            Enabled: { type: 'Boolean', required: true, default: true },
            BuiltIn: { type: "Boolean", required: true, default: true },
            Scope: [
                {
                    Name: { type: 'String', required: true },
                    Params: { type: 'Array' },
                }
            ],
        },

        plabel: {
            Name: { type: 'String', required: true, unique: true },
            Description: { type: 'String' },
            Index: { type: 'Number', required: true },
            Enabled: { type: 'Boolean', default: true },
            Permission: { type: 'Object', default: {} },

            // label could be nagtive, means a user with it will DO NOT has it's permissions
            Negative: { type: 'Boolean', default: false },
        },

        system_notification: {
            User: { type: 'String', refer: 'account' },
            Title: { type: 'String', required: true },
            Content: { type: 'String' },
            Read: { type: 'Boolean', default: false },
            Category: { type: 'String' },
        },

        // 静态资源访问权限控制
        staticResourcePermissionControl: {
            User: { type: 'String', refer: 'account', required: true }, // 创建用户
            ResourcePath: { type: 'String', index: true, required: true, unique: true }, // 资源路径

            Users: { type: 'String' },       // 逗号分割的字符串，每一个代表一个允许访问的用户ID, self代表资源创建者本人
            Referers: { type: 'String' },    // 逗号分割的字符串，每一个代表一个允许访问的来源
            Permissions: { type: 'String' }, // 逗号分割的字符串，每一个代表一个api路径
        },
    },
    utils: {
        verify_api_permission,
        ...require('./utils')
    },
    hasPermission: async (req, mdl) => {
        // compare user permissions, completed permissions, and this api path
        // all the other APIs
        let access_token = req.cookies.token || req.header('Authorization');
        let cacheData = (await req.app.cache.get(access_token)) || {};

        let id = cacheData.userId;
        let user;

        // 用来做第三方集成身份认证的字段
        let appid = req.body.AppId || req.header('AppId');
        let ts = req.body.Timestamp || req.header('Timestamp');
        let sign = req.body.Sign || req.header('Sign');

        if (cacheData.type === 'wx') {
            // login with wechat
            user = await req.app.models['account'].findOne({ id, Enabled: true, Deleted: false });
        } else if (cacheData.type === 'pwd') {
            // login with username/email/phone and password
            user = await req.app.models['account'].findOne({ id, Enabled: true, Deleted: false });
        } else if (appid && sign && ts) {
            // 第三方系统集成
            const tmpUser = await req.app.models['account'].findOne({ id: appid, Enabled: true, Deleted: false });

            if (!tmpUser) {
                return false;
            }

            const tmpSign = crypto.MD5(`${appid}${ts}${tmpUser.Secret}`);

            if (tmpSign !== sign) {
                req.app.logger.debug('user: ' + appid + ',sign: ' + sign + ',ts:' + ts + ',realSign: ' + tmpSign);
                return false;
            }

            // 请求时间不能超过5分钟，且不能比当前时间大于10秒钟
            const now = Date.now();
            if (((now - ts) > 5 * 60 * 1000 )|| ((ts - now) > 10 * 1000)) {
                req.app.logger.debug('user: ' + appid + ',sign: ' + sign + ',ts:' + ts + ',now: ' + now);
                return false;
            }

            // 检查请求时间
            if (tmpUser.LastCallTimestamp && tmpUser.LastCallTimestamp >= ts) {
                // 上次请求时间大于当前时间戳
                return false;
            }

            // 身份验证通过
            tmpUser.isIntegration = true;
            user = tmpUser;

            // 更新时间戳
            tmpUser.LastCallTimestamp = ts;
            await tmpUser.save();
        } else {
            return false;
        }

        if (!user) {
            return false;
        }

        // 刷新令牌有效期，同时保留原有的会话信息（sid/loginAt/ua/deviceId）
        await req.app.cache.put(access_token, { ...cacheData, userId: id, type: cacheData.type }, req.app.config['cacheTimeout']);
        await loginSessions.get_user_sessions(req.app, id);
        await loginSessions.add_user_session(req.app, id, access_token);
        // cache.put(access_token, { userId: id, type: cacheData.type }, req.app.config['cacheTimeout']);
        req.user = user;

        // check user white list, urls in which will be public for all the login users
        const whiteList = ((mdl.config && mdl.config['userWhiteList']) || []);
        for (let i = 0; i < whiteList.length; i += 1) {
            const wl = whiteList[i];

            if (typeof wl === 'string' && wl.toLowerCase() === req.originalUrl.toLowerCase()) return true;

            if (typeof wl === 'object' && new RegExp(wl).test(req.originalUrl)) return true;
        }

        // clear sub account permission for all sub accounts
        // TODO: could we support sub accounts or a sub account??
        if(!mdl.config.subAccountsHaveSubAccountsPermission && req.user && req.user.Parent && req.user.Permission && req.user.Permission.uc && req.user.Permission.uc.sub){
            delete req.user.Permission.uc.sub;
        }

        // if has permission to access the API, then call next
        const hasPerm = await mdl.utils.verify_api_permission(req.app, mdl, user, req.originalUrl);
        if (!!req.originalUrl && hasPerm)
            return true;

        // otherwise return error
        return false;
    },
    i18n: {
        'en-us': {
            'module-title': 'Account',
            'module-description': 'Manage all the accounts and related features in the system.',

            'module-mgmt-title': 'Account management',
            'module-mgmt-description': 'Manage all the accounts in the system.',

            'module-org-title': 'Organization management',
            'module-org-description': 'Manage all the organizations in the system.',
            'module-org-export-title': 'Export Organization',
            'module-org-export-description': 'Export all the organizations from the system.',


            'module-perm-title': 'Permission management',
            'module-perm-description': 'Manage all the permission definitions in the system.',
            'scope-field-label': 'Data Scope',
            'scope-params-header-label': 'Data Scope',
            'scope-params-label': 'Params',

            'Org Based Data Scope': 'Organization based data scope',
            'Data scope base on the organization':'Data scope base on the organization',
            'Self':'Self',
            'My Org': 'The organization',
            'All': 'All',
            'Account Field':'Account field',
            'Org Field':'Organization field',

            'module-label-title': 'Permission Label management',
            'module-label-description': 'Manage all the permission labels in the system.',

            'module-uc-title': 'User Center',
            'module-uc-description': '',
            'module-uc-sub-title': 'Sub Account',
            'module-uc-sub-description': '',
        },
        'zh-cn': {
            'module-title': '账号管理',
            'module-description': '统一管理系统中的账号以及相关功能。',

            'module-mgmt-title': '管理',
            'module-mgmt-description': '统一管理系统中的账号。',

            'module-org-title': '组织机构管理',
            'module-org-description': '统一管理系统中的组织机构。',
            'module-org-export-title': '导出机构',
            'module-org-export-description': '导出系统中所有的机构配置数据。',

            'module-perm-title': '权限定义管理',
            'module-perm-description': '统一管理系统中的权限定义。',
            'scope-field-label': '数据权限',
            'scope-params-header-label': '数据权限',
            'scope-params-label': '关联参数',

            'Org Based Data Scope': '基于组织的数据权限',
            'Data scope base on the organization':'基于组织机构的数据权限控制。',
            'Self':'自己',
            'My Org': '所在机构',
            'All': '全部',
            'Account Field':'代表账号的字段名',
            'Org Field':'代表组织的字段名',

            'module-label-title': '权限标签管理',
            'module-label-description': '统一管理系统中的权限标签。',

            'module-uc-title': '用户中心',
            'module-uc-description': '',
            'module-uc-sub-title': '子账号管理',
            'module-uc-sub-description': '',
        }
    },
    /**
     * Clear cached user permissions, should be called when permission for an user changed all 
     * permissions for all the users changed.
     * 
     * @param {Object} app The app instance
     * @param {String} p The pattern for cache keys, can be an user id. Default is '*' means all.
     */
    clearCachedPermission: (app, p = '*') => {
        // clear all cached permission control (user permissions)
        Promise.resolve(app.cache.keys(`perm_ctrl_${p}`)).then(ks => {
            ks.forEach(k => app.cache.del(k))
        });
    },
    clear_cache_token_by_user_id,
    generate_new_access_token_pwd,
    get_user_sessions: (app, id) => loginSessions.get_user_sessions(app, id),
    resolve_login_policy: (m, user) => loginSessions.resolve_login_policy(m, user),
    hooks: {
        onBegin: (app) => {
            app.use(passport.initialize());
        },
        onModulesReady: (app, mdl) => {
            // register the data scope containers
            app.registerContainer(null, 'DataScope', 'The data scope container which will contains all the data scope definitions.', (c, o) => {
                if (!o.Options || !o.Func) {
                    app.logger.error(`Data scope ${o.name} should have options and func!!`)
                }

                return true;
            });

            // add org based data scope 
            // TODO: should be merged to the dataScopes config?
            app.addDataScope({
                mdl: mdl,
                Name: 'orgDataScope',
                Label: mdl.t('Org Based Data Scope'),
                Description: mdl.t('Data scope base on the organization'),
                Options: [
                    {
                        Label: mdl.t('Self'),
                        Value: 'self',
                        Level: 1, // Level越大，越高权限
                    },
                    {
                        Label: mdl.t('My Org'),
                        Value: 'org',
                        Level: 10,
                    },
                    {
                        Label: mdl.t('All'),
                        Value: 'all',
                        Level: 20,
                    }
                ],
                Default: 'self',
                Params: [
                    {
                        Label: mdl.t('Account Field'),
                        Name: 'Account',
                        Type: 'String'
                    },
                    {
                        Label: mdl.t('Org Field'),
                        Name: 'Org',
                        Type: 'String',
                    }
                ],
                /**
                 * The function to generate the filter object base on the specified data scope
                 */
                Func: (scope, pScope, p) => {
                        return (req, res, next) => {
                        // add filter according to the data scope
                        let val;
                        const filter = {};

                        // get user data scope for the current router
                        if (req.user && req.user.Permission && p) {
                            const pList = p.split('/');
                            let perm = req.user.Permission;
                            let userScope;

                            for (let i = 0; i < pList.length; i += 1) {
                                const pl = pList[i];

                                if (pl) {
                                    if (perm[pl]) {
                                        perm = perm[pl];
                                        if (perm.Scope) {
                                            userScope = perm.Scope;
                                        }
                                    }
                                }
                            }
                            val = userScope ? userScope['orgDataScope'] : undefined;
                        }

                        // make filter
                        if (typeof val !== 'undefined')
                            switch (val.toString()) {
                                case 'self':
                                    if (req.user.Parent && mdl.config.subAccountsHaveSameDateScope){
                                        filter[pScope.Params[0].Account] = {$in: [req.user.id, req.user.Parent]};
                                    } else {
                                        filter[pScope.Params[0].Account] = req.user.id;
                                    }
                                    res.locals.filter = Object.merge({}, res.locals.filter, filter);
                                    break;
                                case 'org':
                                    filter[pScope.Params[0].Org] = req.user.Org;
                                    res.locals.filter = Object.merge({}, res.locals.filter, filter);
                                    break;
                                default:
                                    break;
                            }

                        return next();
                    }
                }
            });
            
            // add data scope from config
            (mdl.config.dataScopes || []).forEach(ds => {
                ds.Options = ds.Options || [];
                ds.Filters = ds.Filters || [];
                ds.Params = ds.Params || [];

                app.addDataScope({
                    OnlyFor: ds.OnlyFor,
                    mdl: mdl,
                    Name: ds.Name,
                    Label: mdl.t(ds.Label),
                    Description: mdl.t(ds.Description),
                    Options: ds.Options.map(dso => {
                        return {
                            Label: mdl.t(dso.Label),
                            Value: dso.Value,
                            Level: dso.Level,
                        };
                    }),
                    Default: ds.Default,
                    Params: ds.Params.map(dsp => {
                        return {
                            Label: mdl.t(dsp.Label),
                            Name: dsp.Name,
                            Type: dsp.Type,
                        };
                    }),
                    /**
                     * The function to generate the filter object base on the specified data scope
                     */
                    Func: (scope, pScope, p) => {
                            return (req, res, next) => {
                            // add filter according to the data scope
                            let val;
    
                            // get user data scope for the current router
                            if (req.user && req.user.Permission && p) {
                                const pList = p.split('/');
                                let perm = req.user.Permission;
                                let userScope;
    
                                for (let i = 0; i < pList.length; i += 1) {
                                    const pl = pList[i];
    
                                    if (pl) {
                                        if (perm[pl]) {
                                            perm = perm[pl];
                                            if (perm.Scope) {
                                                userScope = perm.Scope;
                                            }
                                        }
                                    }
                                }
                                val = userScope ? userScope[ds.Name] : undefined;
                            }
    
                            // make filter
                            if (typeof val !== 'undefined') {
                                const valStr = val.toString();

                                for(let i = 0; i < ds.Options.length; i += 1) {
                                    const dso = ds.Options[i];
                                    if(valStr === dso.Value) {
                                        const dsov = ds.Filters[dso.Value];
                                        
                                        if(typeof dsov === 'object') {
                                            res.locals.filter = Object.merge({}, res.locals.filter, dsov);
                                        } else if (typeof dsov === 'function') {
                                            res.locals.filter = Object.merge({}, res.locals.filter, dsov(req, mdl, pScope, app, scope, p));
                                        }

                                        break;
                                    }
                                }
                            }
    
                            return next();
                        }
                    }
                });
            });

            // register the permission control  containers
            app.registerContainer(null, 'PermissionControl', 'The permission control container which will contains all the permission control definitions.');

            // add permission controls from config
            (mdl.config.permissionControls || []).forEach(pc => {
                app.addPermissionControl(pc);
            });

            app.addPermissionControl(
                /**
                 * Recalculate the user permission according to the user permission labels
                 * 
                 * Positive labels will be merged with the original user permission while negative labels
                 * will be removed (complement) from the User Permission + Positive Labbels.
                 * 
                 * But all the data scope in labbels will not be calculated specially, 
                 * but just merge together with the functional permissions. 
                 * So according to the labels order, the data scopes will be added or merged or removed.
                 * 
                 * @param {Object} user The user instance
                 * @returns Nothing
                 */
                async (user) => {
                    if(!user || !user.Permission || user.Permission === '*') return;

                    if(typeof user.Permission === 'string') {
                        user.Permission = JSON.parse(user.Permission);
                    }

                    // modify user permission according to the permission labels
                    const userLabels = await app.models.plabel.find({Enabled: true, Name: user.Labels || []}, {Name: 1, Permission: 1, Negative: 1}).lean();
                    const labels = {};

                    for(let i = 0; i < userLabels.length; i += 1) {
                        const lb = userLabels[i];

                        labels[lb.Name] = lb;
                    }

                    const positive = [];
                    const negative = [];
                    for(let i = 0; i < user.Labels.length; i += 1) {
                        const lb = labels[user.Labels[i]];

                        if(!lb) continue;

                        if(lb.Negative) {
                            negative.push(lb);
                        } else {
                            positive.push(lb);
                        }
                    }

                    // merge the positive permission
                    const newPermission = Object.merge(...positive.map(pp => pp.Permission), user.Permission);

                    // remove negative permission
                    Object.complement(newPermission, ...negative.map(np => np.Permission));

                    user.Permission = newPermission;
                }
            );
        },
        onLoadRouters: async (app, m) => {
            // define the local strategy
            passport.use(new LocalStrategy(
                function (uname, pwd, done) {
                    if ((pwd === 'wx' || pwd.startsWith('wx:')) && uname.startsWith('wx:')) {
                        // wx login
                        const code = uname.substring(3);
                        const mp = pwd.startsWith('wx:') && pwd.substring(3);
                        wx.code2session(code, mp).then((wxRes) => {
                            let wxResult = wxRes && wxRes.data;

                            if (wxResult && wxResult.openid) {
                                const openidFilter = {};
                                if (mp) {
                                    openidFilter[`Profile.${mp}.WxOpenId`] = wxResult.openid;
                                } else {
                                    openidFilter['Profile.WxOpenId'] = wxResult.openid;
                                }
                                app.models['account'].findOne(
                                    {
                                        // 'Profile.WxOpenId': wxResult.openid,
                                        ...openidFilter,
                                        // Enabled: true,
                                        // Deleted: false,
                                    }).then((user) => {
                                        if (user) {
                                            if (!user.Enabled || user.Deleted) {
                                                done(null, false);
                                            } else {
                                                user.isWx = true;
                                                done(null, user);
                                            }
                                        } else {
                                            // create new 
                                            const profile = {};
                                            if (mp) {
                                                profile[mp] = {
                                                    WxOpenId: wxResult.openid,
                                                };
                                            } else {
                                                profile['WxOpenId'] = wxResult.openid;
                                            }
                                            app.models['account'].create({
                                                Enabled: true,
                                                Deleted: false,
                                                Permission: app.config.account.accountDefaultPermissions || {},
                                                Profile: profile,
                                            }).then((nuser) => {
                                                if (nuser) {
                                                    nuser.isWx = true;
                                                    done(null, nuser);
                                                } else {
                                                    done(null, false);
                                                }
                                            }).catch((err) => {
                                                done(err);
                                            });
                                        }
                                    }).catch((err) => {
                                        done(err);
                                    }
                                );
                            }
                        });
                    } else {
                        const username = crypto.encoder.desDecode(uname, m.config.desKey);
                        const password = crypto.encoder.desDecode(pwd, m.config.desKey);
                        app.models['account'].findOne(
                            {
                                $or: [{ PhoneNumber: username }, { UserName: username }],
                                // Password: password,
                                // Enabled: true,
                                // Deleted: false,
                            }).then(async (user) => {
                                if (!user) { 
                                    // auto create new user
                                    if (m.config.autoCreateNewUser && await app.modules['account'].sms.verify(username, password)) {
                                        const valid_phone = (d) => {
                                            return /^(0|86|17951)?(13[0-9]|14[0-9]|15[0-9]|16[0-9]|17[0-9]|18[0-9]|19[0-9])[0-9]{8}$/.test(d);
                                        };
                                        const valid_email = (d) => {
                                            // eslint-disable-next-line no-useless-escape
                                            return /^(([^<>()\[\]\\.,;:\s@"]+(\.[^<>()\[\]\\.,;:\s@"]+)*)|(".+"))@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\])|(([a-zA-Z\-0-9]+\.)+[a-zA-Z]{2,}))$/.test(d);
                                        }

                                        const userPhoneEmail = {};
                                        if (valid_phone(username)) {
                                            userPhoneEmail.PhoneNumber = username;
                                        } else if (valid_email(username)) {
                                            userPhoneEmail['Profile'] = {
                                                Email: username
                                            };
                                        }
                                        
                                        const permission = Object.assign({}, m.config.accountDefaultPermissions);
                                        clearPermission(permission);
                                        const newU = await app.models['account'].create({
                                            Saved: true,
                                            UserName: username,
                                            Password: '',
                                            Status: m.config.accountRequireAudit ? AccountAuditStatus.Auditing : AccountAuditStatus.Passed,
                                            Permission: permission,
                                            
                                            // set phone number or email
                                            ...userPhoneEmail,
                                        });
                                        return done(null, newU);
                                    } else {
                                        return done(null, false); 
                                    }
                                }

                                if (!user.Enabled || user.Deleted) {
                                    return done(null, false);
                                }

                                const pwdVerified = verifyPassword(password, user.Password, m.config.pwdEncryptMethod || 'md5');

                                return Promise.resolve(app.modules['account'].sms.verify(username, password)).then((smsVerified) => {
                                    if (!pwdVerified && !smsVerified) {
                                        return done(null, false); 
                                    } else {
                                        return done(null, user);
                                    }
                                }).catch((err) => {
                                    if (pwdVerified) {
                                        return done(null, false); 
                                    }

                                    return done(err);
                                });
                            }).catch((err) => {
                                done(err);
                            }
                        );
                    }
                }
            ));

            // captcha
            app.post(`${app.config['baseUrl'] || ''}/captcha`,
                async (req, res) => {
                    const captcha = (m.config.captcha.math ? svgCaptcha.createMathExpr : svgCaptcha.create)({
                        ...m.config.captcha.options,
                    });
                    const uuid = uuidv1();

                    res.app.cache.put(`captcha_${uuid}`, captcha.text, m.config.captcha.cache || 300000);

                    const pathAndStrokeList = [];
                    // 1. 先把每个 <path .../> 整体拎出来
                    const pathRE = /<path\b[^>]*\/>/gi;

                    // 2. 对每个标签再抽属性（顺序无关，可缺）
                    const attrRE = /\b(d|stroke|fill)=["']([^"']*)["']/gi;

                    let pathMatch;

                    while ((pathMatch = pathRE.exec(captcha.data)) !== null) {
                        const obj = { p: undefined, s: undefined, f: undefined };
                        let attrMatch;
                        attrRE.lastIndex = 0;          // 重置内层正则
                        while ((attrMatch = attrRE.exec(pathMatch[0])) !== null) {
                            const [, key, val] = attrMatch;
                            if (key === 'd')      obj.p = val;
                            if (key === 'stroke') obj.s = val;
                            if (key === 'fill')   obj.f = val;
                        }
                        
                        pathAndStrokeList.push(obj);
                    }

                    res.endWithData({
                        captcha: pathAndStrokeList,
                        f: m.config.captcha.options.background,
                        id: uuid,
                    });
                }
            );

            const verifyCaptcha = async (cid, captcha = '') => {
                if (!captcha) return;

                const captchaCache = await app.cache.get(`captcha_${cid}`);
                if (!captchaCache) return;

                if (m.config.captcha.ignoreCase) {
                    return captchaCache.toLowerCase() === captcha.toLowerCase();
                }

                return captchaCache === captcha;
            };

            // login with the specified strategy
            app.post(`${app.config['baseUrl'] || ''}/logedin`,
                async (req, res) => {
                    // permission control
                    if (!await m.hasPermission(req, m)) {
                        await res.endWithErr(200, 401);
                        return;
                    } else {
                        res.endWithData({});
                        return;
                    }
                }
            );

            // permission control
            app.use(async (req, res, next) => {
                // permission control
                let inWhiteList = false;
                const whiteList = ((m.config && m.config['whiteList']) || []).concat([`${app.config['baseUrl'] || ''}/login`]);
                for (let i = 0; i < whiteList.length; i += 1) {
                    const wl = whiteList[i];

                    if (typeof wl === 'string' && wl.toLowerCase() === req.originalUrl.toLowerCase()) {
                        inWhiteList = true;
                        break;
                    }

                    if (typeof wl === 'object' && new RegExp(wl).test(req.originalUrl)) {
                        inWhiteList = true;
                        break;
                    }
                }

                if (inWhiteList) {
                    await m.hasPermission(req, m)
                    return next();
                }
                
                if (!await m.hasPermission(req, m)) {
                    if (req.user && req.user.id) {
                        await res.endWithErr(400, 401);
                    }
                    else {
                        res.clearCookie('token');
                        await res.endWithErr(401);
                    }

                    return;
                }

                // update token in cookies
                const token = req.cookies.token;
                if (token) {
                    res.cookie('token', token, {
                        httpOnly: true,     // 防止 XSS 读取
                        secure: (m.config['secureCookie'] === false) ? false : true,       // 仅 HTTPS 传输
                        sameSite: 'strict', // CSRF 防护
                        maxAge: app.config['cookieTimeout'],
                    });
                }

                // check for force reset pwd
                const resetP = m.config && m.config['forceResetPwd'];

                if(resetP && req.user && req.user.id) {
                    const updateAt = req.user.PwdUpdatedAt || req.user.CreatedDate || req.user.LastUpdateDate;
                    const pastP = new Date() - updateAt;

                    if(pastP > (resetP * 24 * 3600 * 1000)) {
                        await res.makeError(403, 'RSTPWD');
                        return next('route');
                    }
                }

                return next();
            });

            // login with the specified strategy
            app.post(`${app.config['baseUrl'] || ''}/login`,
                passport.authenticate(m.config['strategy'] || 'local', { session: false }),
                async (req, res, next) => {
                    if (res._headerSent) return;

                    // check captcha
                    if(m.config.captcha.login && !res.locals.__ignore_login_captcha && !((req.body.password === 'wx' || req.body.password.startsWith('wx:')) && req.body.username.startsWith('wx:'))) {
                        const { captcha, id : cid } = req.body.captcha || {};
                        if (!captcha || !cid) {
                            res.makeError(400, 'Please provide captcha code!', m);
                            return next('route');
                        }

                        if (!await verifyCaptcha(cid, captcha)) {
                            res.makeError(400, 'Captcha code is incorrect!', m);
                            return next('route');
                        }
                    }

                    // set token into cookie
                    let access_token = req.cookies.token || req.header('Authorization');
                    let token;

                    // 该账号允许的并发登录数（会话数）及超限处理方式
                    const multiDevice = m.config['multiDevice'] || {};

                    let policy;
                    try {
                        policy = await loginSessions.resolve_login_policy(m, req.user);
                    } catch (ex) {
                        // 配置里的函数可能出错（如访问数据库失败），不能让请求一直挂着
                        app.logger.error(ex.message);
                        res.makeError(500, app.get('env') === 'production'
                            ? 'System error, please contact with the system administrator!'
                            : (ex.message || 'Failed to resolve login policy!'), m);
                        return next('route');
                    }

                    const maxLogins = policy.max;
                    const onLimit = policy.onLimit;

                    // 该账号当前已有的登录会话，本次请求携带的旧令牌即将被替换，不占用名额
                    const sessions = await loginSessions.get_user_sessions(app, req.user.id);
                    const others = sessions.filter(s => s.token !== access_token);

                    if (others.length >= maxLogins) {
                        if (onLimit === 'reject') {
                            res.makeError(409, 'Too many active logins', m);
                            return next('route');
                        }

                        // kickOldest: 踢掉最早的会话，腾出名额给本次登录
                        const toKick = loginSessions.pick_sessions_to_kick(others, maxLogins);
                        for (let i = 0; i < toKick.length; i += 1) {
                            await app.cache.del(toKick[i].token);
                            await loginSessions.remove_user_session(app, req.user.id, toKick[i].token);
                        }
                    }

                    // 作废本次请求携带的旧令牌
                    if (access_token) {
                        await app.cache.del(access_token);
                        await loginSessions.remove_user_session(app, req.user.id, access_token);
                    }

                    // 本次登录生成独立令牌，并记录会话信息
                    token = uuidv1();
                    await app.cache.put(token, {
                        userId: req.user.id,
                        type: req.user.isWx ? 'wx' : 'pwd',
                        sid: uuidv4(),
                        loginAt: Date.now(),
                        ua: req.header('user-agent') || '',
                        deviceId: req.header(multiDevice.deviceHeader || 'x-device-id') || '',
                    }, app.config['cacheTimeout']);
                    try {
                        await loginSessions.add_user_session(app, req.user.id, token);
                    } catch (ex) {
                        await app.cache.del(token);
                        throw ex;
                    }

                    res.cookie('token', token, {
                        httpOnly: true,     // 防止 XSS 读取
                        secure: (m.config['secureCookie'] === false) ? false : true,       // 仅 HTTPS 传输
                        sameSite: 'strict', // CSRF 防护
                        maxAge: app.config['cookieTimeout'],
                    });

                    res.addData({
                        Name: (req.user.Profile && req.user.Profile.Name) || req.user.PhoneNumber || req.user.UserName || '',
                        Account: req.user.PhoneNumber || req.user.UserName,
                        Avatar: req.user.Profile && req.user.Profile.Avatar ? req.user.Profile.Avatar : '',
                        Status: req.user.Status,
                    }, false);

                    return next();
                }
            );

            app.post(`${app.config['baseUrl'] || ''}/logout`,
                async (req, res, next) => {
                    let access_token = req.cookies.token || req.header('Authorization');

                    // call logout of the passport
                    req.logout((err) => {
                        if (err) {
                            app.logger.error(err.message || err);
                        }
                    });

                    // clear the cached token
                    res.clearCookie('token');

                    // 只作废本次登录对应的令牌，其它设备/浏览器的会话不受影响
                    if (access_token) {
                        await app.cache.del(access_token);
                        if (req.user && req.user.id) {
                            await loginSessions.remove_user_session(app, req.user.id, access_token);
                        }
                    }

                    res.locals.data = {};

                    return next();
                }
            );

            app.post(`${app.config['baseUrl'] || ''}/can_i`,
                async (req, res, next) => {
                    const urls = (req.body.url || '').split(',');
                    let canDo = [];

                    for (let i = 0; i < urls.length; i += 1) {
                        const url = urls[i];

                        if (!url || !req.user || !await res.app.modules.account.utils.verify_api_permission(req.app, m, req.user, url)) {
                            canDo[i] = false;
                        } else {
                            canDo[i] = true;
                        }
                    }

                    if (canDo.length === 1) canDo = canDo[0];

                    res.addData({ can: canDo });

                    return next();
                }
            );

            // send sms
            app.post(`${(app.config['baseUrl'] || '')}/register/sms`, async (req, res, next) => {
                try {
                    if (!req.body.PhoneNumber) {
                        res.makeError(408, 'Please provide phone number!', m);
                        return next('route');
                    }
                    const phone = crypto.encoder.desDecode(req.body.PhoneNumber, m.config.desKey);

                    // check user existance if necessary
                    if (req.body.exists !== 'all') {
                        const existsCount = await res.app.models.account.countDocuments({$or: [
                            { PhoneNumber: phone },
                            { 'Profile.Email': phone },
                        ]});
    
                        if (req.body.exists === true && existsCount <= 0) {
                            res.makeError(409, 'User not exists!', m);
                            return next('route');
                        }
                        if (req.body.exists === false && existsCount > 0) {
                            res.makeError(410, 'User aleady exists!', m);
                            return next('route');
                        }
                    }

                    let result;
                    try {
                        result = await m.sms.sendRandom(phone, m.config.smsFormat || undefined, true, req.body.smsTemp || 'register');
                    } catch (ex) {
                        app.logger.error(ex.message);
                        res.makeError(504, ex.message || 'Failed to send sms!', m);
                        return next('route');
                    }

                    if (!result) {
                        res.makeError(500, 'Failed to send sms!', m);
                        return next('route');
                    }
                } catch (ex) {
                    res.makeError(502, ex.message || 'Failed to send sms!', m);
                    return next('route');
                }

                res.addData({});
                return next();
            })

            // verfiy the sms code
            app.post(`${(app.config['baseUrl'] || '')}/register/verify`, async (req, res, next) => {
                if (!req.body.PhoneNumber || !req.body.code) {
                    res.makeError(409, 'Please provide phone number and the sms code!', m);
                    return next('route');
                }
                const phone = crypto.encoder.desDecode(req.body.PhoneNumber, m.config.desKey);
                const result = await m.sms.verify(phone, req.body.code, req.body.delete === false ? false : true);
                // app.logger.debug(cache.exportJson());

                if (!result) {
                    res.makeError(403, 'Code verification failed!', m);
                    return next('route');
                }

                res.addData({});
                return next();
            })

            // verify phone number (duplication) for register
            app.post(`${(app.config['baseUrl'] || '')}/register/verify/phone`, async (req, res, next) => {
                if (!req.body.PhoneNumber) {
                    res.makeError(408, 'Please provide phone number!', m);
                    return next('route');
                }
                const phone = crypto.encoder.desDecode(req.body.PhoneNumber, m.config.desKey);
                const exists = await res.app.models.account.findOne({
                    $or: [{ PhoneNumber: phone }, { UserName: phone }],
                });
                res.addData({ used: !!exists });
                return next();
            })

            // register with username password
            app.post(`${(app.config['baseUrl'] || '')}/register`,
                async (req, res, next) => {
                    if (!req.body.Password || !req.body.PhoneNumber || !req.body.code) {
                        res.makeError(400, 'Please provide phone number, sms code and the password!', m);
                        return next('route');
                    }
                    const phone = crypto.encoder.desDecode(req.body.PhoneNumber, m.config.desKey);
                    const password = crypto.encoder.desDecode(req.body.Password, m.config.desKey);
                    if (password.length < 6) {
                        res.makeError(402, 'Password does not meet the requirement!', m);
                        return next('route');
                    }

                    const result = await m.sms.verify(phone, req.body.code);

                    if (!result) {
                        res.makeError(403, 'Code verification failed!', m);
                        return next('route');
                    }

                    // check captcha
                    if(m.config.captcha.register) {
                        const { captcha, id : cid } = req.body.captcha || {};
                        if (!captcha || !cid) {
                            res.makeError(400, 'Please provide captcha code!', m);
                            return next('route');
                        }

                        if (!await verifyCaptcha(cid, captcha)) {
                            res.makeError(400, 'Captcha code is incorrect!', m);
                            return next('route');
                        }
                    }

                    const valid_phone = (d) => {
                        return /^(0|86|17951)?(13[0-9]|14[0-9]|15[0-9]|16[0-9]|17[0-9]|18[0-9]|19[0-9])[0-9]{8}$/.test(d);
                    };
                    const valid_email = (d) => {
                        // eslint-disable-next-line no-useless-escape
                        return /^(([^<>()\[\]\\.,;:\s@"]+(\.[^<>()\[\]\\.,;:\s@"]+)*)|(".+"))@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\])|(([a-zA-Z\-0-9]+\.)+[a-zA-Z]{2,}))$/.test(d);
                    }

                    const userPhoneEmail = {};
                    let isPhone = false;
                    let isEmail = false;

                    if (valid_phone(phone)) {
                        userPhoneEmail.PhoneNumber = phone;
                        isPhone = true;
                    } else if (valid_email(phone)) {
                        isEmail = true;
                        userPhoneEmail.UserName = phone;
                        userPhoneEmail['Profile'] = {
                            Email: phone
                        };
                    } else {
                        userPhoneEmail.UserName = phone;
                    }

                    if (isPhone) {
                        const existPhone = await res.app.models.account.countDocuments({ PhoneNumber: phone });
                        if (existPhone) {
                            res.makeError(404, 'The phone number was used already!', m);
                            return next('route');
                        }
                    }

                    if (isEmail) {
                        const existPhone = await res.app.models.account.countDocuments({ 'Profile.Email': phone });
                        if (existPhone) {
                            res.makeError(405, 'The email address was used already!', m);
                            return next('route');
                        }
                    }

                    // only create with specified fields
                    res.locals.body = {
                        Saved: true,
                        // PhoneNumber: phone,
                        ...userPhoneEmail,
                        Password: encryptPwd(password, m.config.pwdEncryptMethod || 'md5')
                    }

                    if (!m.config.accountRequireAudit) {
                        res.locals.body.Status = AccountAuditStatus.Passed;
                    } else {
                        res.locals.body.Status = AccountAuditStatus.Auditing;
                    }

                    const defaultPerm = Object.assign({}, m.config.accountDefaultPermissions);
                    clearPermission(defaultPerm);
                    res.locals.body.Permission = defaultPerm;

                    return next();
                },
                app.CreateDocument('account')
            );

            // recover password
            app.post(`${(app.config['baseUrl'] || '')}/recover`,
                async (req, res, next) => {
                    if (!req.body.Password || !req.body.PhoneNumber || !req.body.code) {
                        res.makeError(400, 'Please provide phone number, sms code and the password!', m);
                        return next('route');
                    }
                    // check captcha
                    if(m.config.captcha.recover) {
                        const { captcha, id : cid } = req.body.captcha || {};
                        if (!captcha || !cid) {
                            res.makeError(400, 'Please provide captcha code!', m);
                            return next('route');
                        }

                        if (!await verifyCaptcha(cid, captcha)) {
                            res.makeError(400, 'Captcha code is incorrect!', m);
                            return next('route');
                        }
                    }

                    const phone = crypto.encoder.desDecode(req.body.PhoneNumber, m.config.desKey);
                    const password = crypto.encoder.desDecode(req.body.Password, m.config.desKey);

                    const result = await m.sms.verify(phone, req.body.code);

                    if (!result) {
                        res.makeError(403, 'Code verification failed!', m);
                        return next('route');
                    }

                    // only create with specified fields
                    if (m.config.recoverNoSamePwd) {
                        let oldPwd = req.user && req.user.Password;
                        if (!oldPwd) {
                            const theUser = await res.app.models.account.findOne({$or: [
                                { PhoneNumber: phone },
                                { 'Profile.Email': phone },
                            ]});
    
                            oldPwd = theUser && theUser.Password;
                        }

                        if (oldPwd && verifyPassword(password, oldPwd, m.config.pwdEncryptMethod || 'md5')) {
                            res.makeError(406, 'New password cannot be the same as the old one!', m);
                            return next('route');
                        }
                    }

                    res.locals.body = {
                        Password: encryptPwd(password, m.config.pwdEncryptMethod || 'md5'),
                    }

                    res.locals.filter = {$or: [
                        { PhoneNumber: phone },
                        { 'Profile.Email': phone },
                    ]}

                    return next();
                },
                app.UpdateDocument('account', false, (req, res) => {
                    res.locals.data = {};
                })
            );

            // get service list base on the current user permission
            app.get(`${app.config['baseUrl'] || ''}/_service_list`,
                async (req, res, next) => {
                    if (!req.user || !req.user.Permission || Object.keys(req.user.Permission).length <= 0) {
                        res.addData({});
                        return next('route');
                    }

                    let filter;
                    let scopeFilter = {};
                    if (req.user.Permission !== '*') {
                        const permPathList = getPermissionPathList(req.user.Permission);
                        filter = { Path: { $in: permPathList } };

                        for (let i = 0; i < permPathList.length; i += 1) {
                            const p = permPathList[i];
                            const pScope = Object.nestValue(req.user.Permission, p.replace(/^\//,'').replace(/\//g, '.'));

                            if (pScope && pScope.Scope) {
                                scopeFilter[p] = pScope.Scope;
                            }
                        }
                    }

                    res.addData(await __getServiceList(res, filter, scopeFilter));

                    return next();
                },
            );

            // process configured data scope
            app.use(function _data_scope_middleware_start (req, res, next) {
                return next();
            });
            app.use(function _data_scope_middleware_end (req, res, next) {
                return next();
            });

            const insertDataScopeMW = (p, n, mw) => {
                // get existing flow routers markers
                const firstIndex = app._router.stack.findIndex(r => r.name === '_data_scope_middleware_start');
                let lastIndex = app._router.stack.findIndex(r => r.name === '_data_scope_middleware_end');

                if (firstIndex < 0 || lastIndex < 0) {
                    app.logger.error('Cannot find the data scope marker middleware!!');
                    process.exit(-1);
                }

                // temp store rest middlewares
                let restRouters = app._router.stack.splice(firstIndex + 1);

                if (restRouters.findIndex(r => r.name === n) < 0) {
                    app.logger.debug(`Adding data scope mw: ${n}`)
                    Object.defineProperty(mw, 'name', { value: n });
                    app.use(`${app.config.baseUrl}${p}(/*)?`, mw);
                }

                // restore the rest middlewares
                app._router.stack = app._router.stack.concat(restRouters);
            };

            const dataScopeList = app.getContainerContent('DataScope');
            for (let i = 0; i < dataScopeList.length; i += 1) {
                const ds = dataScopeList[i];

                if (await app.models.permission.countDocuments({ "Scope.Name": ds.Name }) > 0) {
                    const sList = await app.models.permission.find({ "Scope.Name": ds.Name });
                    for (let j = 0; j < sList.length; j += 1) {
                        const service = sList[j];

                        if(ds.OnlyFor && ds.OnlyFor.findIndex(dsof => {
                            return (dsof.startsWith('/') ? dsof : '/dsof').startsWith(service.Path);
                        }) < 0) continue;

                        if (service.Path) {
                            insertDataScopeMW(service.Path, `${service.Path.replace(/\//g, '_')}_${ds.Name}`, ds.Func(ds, service.Scope.find(ss => ss.Name === ds.Name), service.Path));
                        }
                    }
                }

            }
        },
        onRoutersReady: async (app, m) => {
            // file uploads
            app.post(
                `${app.config.baseUrl}/upload`,
                async (req, res, next) => {
                    if (!res.locals.data?.id) return next();
                    if (!req.body?.perms && !req.body?.refs && !req.body?.users) return next();

                    // save the permission control info
                    const assetsFilePath = res.locals.data?.id.split(/[\\|/]/g).slice(-2).join('/');
                    await app.models.staticResourcePermissionControl.create({
                        User: req.user?.id,
                        ResourcePath: assetsFilePath,

                        Users: req.body?.users || '',
                        Permissions: req.body?.perms || '',
                        Referers: req.body?.refs || '',
                    })
        
                    return next();
                }
            );
            // multiple files upload
            app.post(
                `${app.config.baseUrl}/uploads`,
                async (req, res, next) => {
                    if (!res.locals.data?.length) return next();
                    if (!req.body?.perms && !req.body?.refs && !req.body?.users) return next();

                    // save the permission control info
                    for (let i = 0; i < res.loals.data.length; i += 1) {
                        const resi = res.locals.data[i];
                        if (!resi?.id) continue;

                        const assetsFilePath = resi?.id.split(/[\\|/]/g).slice(-2).join('/');
                        await app.models.staticResourcePermissionControl.create({
                            User: req.user?.id,
                            ResourcePath: assetsFilePath,

                            Users: req.body?.users || '',
                            Permissions: req.body?.perms || '',
                            Referers: req.body?.refs || '',
                        })
                    }
        
                    return next();
                }
            );

            // 静态资源身份验证
            async function checkPerm (req) {
                // 验证是静态资源请求
                const assetsPath = req.originalUrl;
                if (!assetsPath || !assetsPath.startsWith(app.config.assetsUrlPrefix)) {
                    return false;
                }

                // 获取当前资源的权限控制
                const assetsFilePath = assetsPath.replace(app.config.assetsUrlPrefix, '').split(/[\\|/]/g).slice(-2).join('/');
                const assetsPerm = await app.models.staticResourcePermissionControl.findOne({ ResourcePath: assetsFilePath }).lean();

                // 如果没有保存对应的权限控制，说明是公开资源
                if (!assetsPerm || (!assetsPerm.Users && !assetsPerm.Permissions && !assetsPerm.Referers)) {
                    return true;
                }

                // 验证referer。并不完全可靠，但能防一部分无脑盗链
                // 配置可能太复杂，所以先不需要
                const neededReferer = assetsPerm.Referers || '';

                // check referrer
                const referer = req.get('Referer') || '';
                let refererPath = '/';
                try {
                    const urlObj = new URL(referer);
                    refererPath = urlObj.pathname;
                } catch (ex) {
                    refererPath = '/';
                }

                if (!refererPath || refererPath === '/') {
                    return false;
                }

                const pdfjsReg = new RegExp(`^${app.config.frontendPublicPath || ''}\/pdfjs(_.+)?\/web\/viewer.html$`);
                const refererMatched = pdfjsReg.test(refererPath) || neededReferer.split(/,|，/).map((nr) => new RegExp(nr)).some((reg) => reg.test(refererPath));

                if (!refererMatched) {
                    return false;
                }

                // 验证host。并不完全可靠，但能防一部分无脑盗链
                const host = req.get('Host') || '';

                if (!host || (app.config.host !== host && app.config.host !== `https://${host}` && app.config.host !== `http://${host}`)) {
                    return false;
                }

                // 验证用户
                const neededUsers = assetsPerm.Users || '';
                if (neededUsers) {
                    if (!req.user?.id) return false;

                    const userList = neededUsers.split(/,|，/) || [];
                    let userMatched = false;
                    for (let i = 0; i < userList.length; i += 1) {
                        const u = userList[i];
                        if ((u.toLowerCase() === 'self' && req.user.id === assetsPerm.User.toString()) || req.user.id === u) {
                            userMatched = true;
                            break;
                        }
                    }

                    if (!userMatched) {
                        return false;
                    }
                }

                // 验证权限
                const neededPerms = assetsPerm.Permissions || '';
                const permList = neededPerms.split(/,|，/) || [];
                if (permList.length <= 0) {
                    return true;
                }

                // 验证权限列表
                if (!req.user?.id) {
                    return false;
                }

                let hasPerm = false;
                for (let i = 0; i < permList.length; i += 1) {
                    const p = permList[i];
                    if (verify_api_permission(req.app, m, req.user, p)) {
                        hasPerm = true;
                        break;
                    }
                }

                return hasPerm;
            }
            app.use(`/assets`, async (req, res, next) => {
                if (await checkPerm(req)) {
                    return next()
                } else {
                    res.status(404).end();
                }
            });

            // create default user if it's an empty db
            if (await m.models['account'].countDocuments({}) <= 0) {
                // let perms = app.ctx.serviceList()
                // if (!clearPermission(perms)) {
                //     perms = {}
                // }
                const perms = '*';

                await m.models.account.create({
                    Saved: true,
                    Enabled: true,
                    Deleted: false,
                    UserName: m.config.defaultAccountName || 'admin',
                    Password: crypto.MD5(m.config.defaultAccountPwd) || 'f6fdffe48c908deb0f4c3bd36c032e72',
                    Permission: perms,
                    Status: AccountAuditStatus.Passed,
                    Profile: {
                        Name: 'SuperAdmin'
                    }
                });
            }

            // clear all cached permission control (user permissions)
            m.clearCachedPermission(app);

            // TODO: remove service list which are in the white list
        },
        onAppReady: (app) => {
            let redisStore = new RedisStore({
                client: app.redis,
                prefix: app.config.prefix || 'xx-eis:',
            });

            app.use(
                session({
                  store: redisStore,
                  resave: false, // required: force lightweight session keep alive (touch)
                  saveUninitialized: false, // recommended: only save session when data exists
                  secret: eis.session.secret || 'default eis session secret',
                }),
            );

            app.use(passport.session());
        },
    },
    notify: (user, title, content, category) => {
        if (!user || !title) {
            return;
        }

        return app.models.system_notification.create({
            User: user,
            Title: title,
            Content: content,
            Category: category,
        });
    },
})