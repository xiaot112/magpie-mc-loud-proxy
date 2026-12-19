/**
 * mc-loud-proxy × magpie —— 把整条代理链**内嵌**进 magpie 的供应商插件。
 *
 * 插件**内嵌**整条代理链：直接 import 同目录的 `server.mjs`，在 Bun 宿主进程里派发请求。
 * 不监听端口、不起子进程、不需要 bash —— 令牌在 magpie 里登录一次就够。
 * 因此插件自身没有任何网络选项（没有 port / host）：端口这种东西根本不会出现。
 *
 * 为什么能这样：`server.mjs` 末尾导出了无头入口 `dispatch()`（见其中
 * “[无头嵌入入口]”一节），它复用整条已经写好的请求处理器（上游签名、会话绑定、
 * 工具循环、流式解析、并发槽位），只是用内存里的 IncomingMessage/ServerResponse
 * 而不是 socket。所以代理的功能一样不少，只是不再需要那个 HTTP 端口。
 *
 * 凭据流：
 *   magpie 登录（auth.methods）→ 解析成 账号 + 令牌 → 写进 server.mjs 的 CFG
 *   （经由它自己的 persistConfig，格式与 /setup 完全一致）→ 之后的请求自动带上。
 *   令牌**不经过** magpie 之外的任何网络。
 *
 * 关于 `server.mjs`：它**原样 vendored**（未打补丁）自上游项目
 *   https://github.com/lzp665/mc-loud-proxy
 * 本插件只依赖它导出的几个符号（dispatch/CFG/persistConfig/parseAuthorization）。
 * 上游有更新时，把新的 `server.mjs` 覆盖同目录即可，插件本体不用动。
 *
 * 选项（magpie plugin options mc-loud-proxy '{...}'）：
 *   model      默认模型 id；不填用账号当前在用的那个
 *   timeoutMs  单次请求超时，默认 300000（上游慢，五分钟很常见）
 */
import { dispatch, CFG, persistConfig, parseAuthorization } from './server.mjs';
import { normalizeModels, parsePastedToken, usageWindows, needsSignIn } from './lib.mjs';

const PROVIDER = 'mc-loud-proxy';

/**
 * 读选项：插件选项优先，其次环境变量。
 *
 * 只剩两个 —— 本插件是**纯内嵌**的：请求由 dispatch() 在内存里派发，
 * 不 listen 任何端口、不起子进程，所以没有 port / host 之类的网络选项。
 * 上游内核确实保留了独立运行的能力，但那是上游自己的事，插件用不到。
 */
function opts(options = {}) {
  return {
    model: String(options.model ?? process.env.MCLOUD_MODEL ?? ''),
    // 收敛成正数：Number('abc') 是 NaN，setTimeout(NaN) 会**立刻**触发，
    // 表现为每次请求都瞬间超时。所以这里自己判一遍，非法值回落默认。
    timeoutMs: (() => {
      const n = Number(options.timeoutMs ?? process.env.MCP_MCLOUD_TIMEOUT_MS ?? 300000);
      return Number.isFinite(n) && n > 0 ? n : 300000;
    })(),
  };
}

/** 走 dispatch，带超时。路径用 OpenAI 兼容的那几个，server.mjs 的网关负责协议转换。 */
async function call(o, method, path, body) {
  const headers = { 'content-type': 'application/json' };
  // 代理自己的 apiKey（如果用户在 config.json / PROXY_KEY 里设过）
  if (CFG.apiKey) headers.authorization = CFG.apiKey.startsWith('Bearer ') ? CFG.apiKey : `Bearer ${CFG.apiKey}`;
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), o.timeoutMs);
  try {
    return await dispatch({ method, path, headers, body, signal: ac.signal });
  } finally {
    clearTimeout(t);
  }
}

const json = async (r) => {
  const text = await r.text();
  try {
    return text ? JSON.parse(text) : {};
  } catch {
    return { __raw: text };
  }
};

export const McLoudProxyPlugin = async (input, options) => {
  const o = opts(options);

  // 卡片按钮：把"贴令牌"和"重取模型"直接放在供应商那一行，不用另开页面
  const cardActions = input?.magpie?.cardActions
    ? [{ id: 'reload-models', label: '重新拉取模型' }]
    : undefined;

  /**
   * 把一整串 Authorization 原样写进代理（内存 CFG + config.json 双写）。
   *
   * 【为什么原样】上游认的是整个 Basic 载荷，形如
   *   base64("pc:17839969330:LjyHRXd0|1|RCS|1799818908750|pu40_...")
   * 前缀有 pc / mobile / web 几种，令牌本身用 | 分段（含到期时间戳）。
   * 早先的实现是"拿账号和令牌用 buildBasic 重组"，结果把 pc 换成 mobile、
   * 还把整串又套了一层 Basic —— 上游直接 401，表现为"authtoken 不对、模型无响应"。
   * 所以这里一个字都不改，和 server.mjs 的 /setup 收到 Basic 串时的做法一致。
   */
  const applyAuthorization = (authorization) => {
    const auth = String(authorization || '').trim();
    if (!/^Basic\s+[A-Za-z0-9+/=]+$/i.test(auth)) {
      throw new Error('不是合法的 Authorization（应以 Basic 开头后跟 base64）');
    }
    const parsed = parseAuthorization(auth);
    if (!parsed) throw new Error('Authorization 能解，但不像「前缀:账号:令牌」结构');
    persistConfig({ authorization: auth, account: parsed.account, realToken: parsed.secret });
    CFG.authorization = auth;
    CFG.account = parsed.account;
    CFG.realToken = parsed.secret;
    // userId 不在令牌里，换一次并写回；拿不到就保留原值，不阻断登录
    return { account: parsed.account, expiresAt: parsed.expiresAt };
  };

  return {
    // ---- 供应商与默认模型 ----
    config: async (cfg) => {
      cfg.provider ??= {};
      cfg.provider[PROVIDER] ??= {
        name: '中国移动云盘 AI',
        // OpenAI 兼容：chat completions
        npm: '@ai-sdk/openai-compatible',
        // 内嵌模式没有本地端口，api 只为满足 AI SDK 的形状
        api: 'http://127.0.0.1',
        models: {},
      };
      if (o.model) cfg.provider[PROVIDER].models[o.model] ??= defaultModel(o.model);
    },

    // ---- 登录：在这里配 Authorization ----
    auth: {
      provider: PROVIDER,
      methods: [
        {
          type: 'api',
          label: 'Authorization',
          placeholder: 'TokenCatcher 抓到的整串，形如 Basic cGM6MTc4Mzk5...',
          // 只问一串，不问手机号。
          // 【为什么】TokenCatcher 抓到的是完整的 "Basic base64(pc:账号:令牌|1|RCS|到期|...)"，
          // 上游认的是这一整串。拆成"手机号 + 令牌"再重组必然破坏它：
          // 前缀可能是 pc/mobile/web、令牌含 | 分隔的多段，拼回去就对不上（实测 401）。
          // 所以这里只收整串，原样交给 server.mjs（它的 /setup 也是原样存）。
          prompts: [
            {
              type: 'password',
              key: 'authorization',
              message: 'Authorization',
              placeholder: 'Basic cGM6MTc4Mzk5...',
            },
          ],
          async authorize(inputs) {
            const pasted = String(inputs?.authorization ?? inputs?.text ?? inputs?.key ?? '').trim();
            if (!pasted) {
              return {
                type: 'failed',
                error: '请粘贴 TokenCatcher 抓到的整串 Authorization（形如 Basic cGM6MTc4Mzk5...）。不需要填手机号。',
              };
            }

            const parsed = parsePastedToken(pasted);
            // 有现成 authorization 就用它，绝不再拼一次
            if (parsed.authorization) {
              applyAuthorization(parsed.authorization);
              return {
                type: 'success',
                key: parsed.authorization,
                metadata: {
                  account: parsed.account,
                  source: parsed.source,
                  warnings: parsed.warnings,
                },
              };
            }
            return { type: 'failed', error: parsed.warnings.join('；') || '没认出合法的 Authorization。请把整串 Basic 直接贴进来' };
          },
        },
      ],

      loader: async (getAuth) => {
        const auth = await getAuth();
        // key 就是整串 Authorization（见 authorize）。换了账号/令牌就推进 CFG，
        // 保证后续请求用的是最新凭据 —— 原样推进，不再解析重组。
        const authorization = String(auth?.key || auth?.access || '').trim();
        if (authorization && authorization !== CFG.authorization) {
          try {
            applyAuthorization(authorization);
          } catch {
            /* 已经存了一份坏串：不在这里反复写盘，等下次登录修 */
          }
        }
        return {
          // 内嵌派发：AI SDK 仍会按 api 拼 URL，由 fetch 拦下来改写
          baseURL: 'http://127.0.0.1/v1',
          async fetch(reqInput, init) {
            // AI SDK 给的是完整 URL，内嵌模式只认它的 method/body
            const body = typeof init?.body === 'string' ? init.body : init?.body ? String(init.body) : null;
            return call(o, init?.method || 'POST', '/v1/chat/completions', body);
          },
        };
      },

      // ---- 额度卡片 ----
      async usage(getAuth) {
        try {
          const auth = await getAuth();
          // 账号是 magpie 侧的记录（login 时从粘贴文本里解析出来的）
          const account = String(auth?.metadata?.account || '').trim();
          const state = {
            account: account || (CFG.account ? String(CFG.account) : ''),
            // 过期时间由 server.mjs 从令牌里的 13 位时间戳段解析，不猜
            tokenExpiresAt: parseAuthorization(CFG.authorization)?.expiresAt || null,
          };
          // 没有账号不等于不能用（config.json 可能已配好），只是卡片上看不出是谁
          if (!state.account) {
            return {
              plan: '中国移动云盘',
              windows: usageWindows(state),
              error: '未记录账号，重新登录一次即可在卡片上显示',
              signIn: 'kept',
              actions: cardActions,
            };
          }
          // 令牌临期：magpie 这边的钥匙没失效，该做的是重贴一次令牌
          if (needsSignIn(state)) {
            return {
              plan: '中国移动云盘',
              user: state.account,
              error: '令牌即将过期，请重新登录',
              windows: usageWindows(state),
              signIn: 'kept',
              actions: cardActions,
            };
          }
          return {
            plan: '中国移动云盘',
            user: state.account,
            windows: usageWindows(state),
            actions: cardActions,
          };
        } catch (e) {
          // 读不到状态不算登录失效
          return { error: String(e.message || e).slice(0, 300), windows: [] };
        }
      },
    },

    // ---- 每个账号的模型 ----
    provider: {
      id: PROVIDER,
      async models(provider) {
        const base = provider?.models ?? {};
        let payload = null;
        try {
          const r = await call(o, 'GET', '/v1/models', null);
          if (r.status === 200) payload = await json(r);
        } catch {
          /* 退回内置表 */
        }
        if (!payload?.data) {
          return {
            ...base,
            [Symbol.for('magpie.fellBack')]: true,
            [Symbol.for('magpie.fellBackWhy')]: '读不到模型列表，先用内置表',
          };
        }
        // /v1/models 是 OpenAI 形状：{ data: [{id, display_name, ...}] }
        const listed = normalizeModels(
          { models: payload.data.map((m) => ({ code: m.id, name: m.display_name || m.id })), modelsSource: 'account' },
          {},
        );
        return Object.keys(listed).length ? listed : base;
      },
    },

    'chat.headers': async (chatInput, output) => {
      if (chatInput?.model?.providerID !== PROVIDER) return;
      output.headers['x-magpie-proxy-model'] = String(chatInput.model.modelID ?? '');
    },
  };
};

function defaultModel(id) {
  return {
    name: id,
    limit: { context: 128000, output: 32000 },
    capabilities: { reasoning: true, toolcall: false, attachment: true, input: { text: true } },
    cost: { input: 0, output: 0 },
    free: true,
  };
}

export default McLoudProxyPlugin;

// 文档建议的做法：辅助函数挂 _internal，不从入口导出散乱符号（测试用）。
export const _internal = { opts, defaultModel };
