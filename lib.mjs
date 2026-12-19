/**
 * mc-loud-proxy × magpie —— 纯逻辑（无 IO，可在 bun test 里直接跑）。
 *
 * 这里的每个函数都不碰网络、不碰文件，只做字符串/数据结构变换：
 *   parsePastedToken   把 TokenCatcher 抓到的文本解析成账号 + 凭据
 *   parseExpiresAt     解析上游令牌里的 expiresAt（缺省 3 个月，实测值）
 *   usageWindows        把账号状态变成 magpie 的额度窗口
 *   normalizeModels    把 /setup/models 的返回变成 magpie 的模型表
 *   authHeaders        算一次请求要带的头
 *   failedSignIn       统一构造"需要重新登录"的错误
 *
 * 为什么要拆出来：index.mjs 里的钩子只能靠 magpie 宿主跑，而这些分支
 * （解析、时间窗、模型映射）恰恰是最容易写错、又最该被测试钉住的部分。
 */

/** 手机号：中国大陆 11 位，1 开头第二位 3-9。 */
const CN_MOBILE = /1[3-9]\d{9}/;

/** TokenCatcher 抓到的登录响应里，token 字段可能叫的这些名字。 */
const TOKEN_KEYS = ['token', 'authToken', 'auth_token', 'realToken', 'real_token'];

const trim = (v) => String(v ?? '').trim();

/**
 * 从一段文本里取出手机号。
 * 只在"看起来就是手机号"的位置找：JSON 里的 "account"/"mobile"/"phone" 字段，
 * 或整段就是一个 11 位数字，避免把会话 id、时间戳之类误当账号。
 */
export function findAccount(text) {
  const s = String(text ?? '');
  for (const k of ['account', 'mobile', 'phone', 'msisdn']) {
    const m = new RegExp(`["']?${k}["']?\\s*[:=]\\s*["']?(1[3-9]\\d{9})(?!\\d)`).exec(s);
    if (m) return m[1];
  }
  // 整段就是一个手机号（用户直接粘贴账号）
  if (CN_MOBILE.test(s.trim()) && s.trim().length === 11) return s.trim();
  return '';
}

/**
 * 解析用户粘贴的任意文本。
 *
 * 输入可能是：
 *   ① 一整个 Basic 头：`Basic aTgzNjI5Mz....`
 *   ② 抓包工具复制的原始响应，里面有 "token":"xxxx"
 *   ③ 账号与明文 token 两行/两段：`13800138000\nMDAyMDk1MmQzZGU=`
 *   ④ 上面的组合，或额外裹着一层 JSON
 *
 * 返回 { account, secret, authorization, source, warnings }。
 *   account / secret     上游账号与明文 token（secret 可能为空）
 *   authorization        能直接当 Authorization 头发出去的 `Basic <base64>`
 *   source               命中的是哪一种解析路径，用于给人看的提示
 *   warnings             非致命问题（解析成功但不放心的地方）
 *
 * 解析不出来时 authorization 为空字符串，调用方据此判失败。
 */
export function parsePastedToken(input) {
  const warnings = [];
  const raw = String(input ?? '');
  const s = raw.trim();
  if (!s) return { account: '', secret: '', authorization: '', source: 'empty', warnings: ['没有输入内容'] };

  // ① 现成的 Basic 串 —— 整串原样收下，一个字都不改。
  //    这是**最重要的一条**：TokenCatcher 抓到的 Authorization 就是这种，
  //    形如 Basic base64("pc:17839969330:LjyHRXd0|1|RCS|1799818908750|...")。
  //    原样保存才是对的：前缀可能是 pc/mobile/web，令牌里含 | 分隔的多段，
  //    任何"拆出来再拼回去"的做法（把 pc 换成 mobile、或把令牌再套一层 Basic）
  //    都会让上游 401。server.mjs 的 /setup 也是原样存，见它的 raw 分支。
  const basic = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(s);
  if (basic) {
    const decoded = decodeBasic(basic[1]);
    const parts = decoded.split(':');
    const account = parts.length >= 3 && /^1[3-9]\d{9}$/.test(parts[1]) ? parts[1] : '';
    return { account, secret: parts.length >= 3 ? parts.slice(2).join(':') : '', authorization: `Basic ${basic[1]}`, source: 'basic', warnings };
  }

  // ② 文本里**嵌着** Basic 串（抓包里整段贴过来，前后有别的 JSON）
  const embedded = /Basic\s+([A-Za-z0-9+/=]{8,})/i.exec(s);
  if (embedded) {
    const decoded = decodeBasic(embedded[1]);
    const parts = decoded.split(':');
    const account = parts.length >= 3 && /^1[3-9]\d{9}$/.test(parts[1]) ? parts[1] : '';
    if (account) {
      return { account, secret: parts.slice(2).join(':'), authorization: `Basic ${embedded[1]}`, source: 'embedded-basic', warnings };
    }
  }

  // ③ 三段明文 "pc:账号:令牌" / "mobile:账号:令牌"（不 Base64）
  const plain3 = /^(pc|mobile|web|android)\s*:\s*(1[3-9]\d{9})\s*:\s*(\S.{15,})$/i.exec(s);
  if (plain3) {
    const secret = plain3[3].trim();
    const b64 = Buffer.from(`pc:${plain3[2]}:${secret}`, 'utf8').toString('base64');
    return { account: plain3[2], secret, authorization: `Basic ${b64}`, source: 'plain-triple', warnings: ['已按 pc:账号:令牌 重新编码，建议直接贴原始 Basic 串'] };
  }

  // ④ 手机号 + 令牌两行（用户只有这两样）
  const lines = s.split(/[\r\n]+/).map((x) => x.trim()).filter(Boolean);
  if (lines.length >= 2 && CN_MOBILE.test(lines[0]) && lines[0].length === 11) {
    const secret = stripKeyPrefix(lines.slice(1).join('\n'));
    if (secret) {
      return { account: lines[0], secret, authorization: 'Basic ' + Buffer.from(`pc:${lines[0]}:${secret}`, 'utf8').toString('base64'), source: 'account+secret', warnings: ['按 pc:账号:令牌 编码；若上游要 mobile 前缀，请改用整串 Basic 粘贴'] };
    }
  }

  // ⑤ 只有令牌没有账号：靠配置里的账号补
  return {
    account: '',
    secret: stripKeyPrefix(s) || '',
    authorization: '',
    source: 'secret-only',
    warnings: ['只看到令牌，没有账号。请把整串 Basic（Basic cGM6...）直接贴进来'],
  };
}

/** 解 Basic 的 base64；失败返回空串（不抛）。 */
function decodeBasic(b64) {
  try {
    return Buffer.from(String(b64), 'base64').toString('utf8');
  } catch {
    return '';
  }
}

/** 剥掉 "key=" / "key:" 这类字段名前缀。 */
function stripKeyPrefix(text) {
  const s = String(text || '').trim();
  const m = /^[A-Za-z_][A-Za-z0-9_]{0,31}\s*[:=]\s*(.+)$/.exec(s);
  return (m ? m[1] : s).trim();
}

/**
 * 解析 Basic 里的过期时间。
 *
 * mc-loud-proxy 的上游令牌是 JWT 形状的 base64({"exp":<秒>,"iat":...})，
 * 但夹在账号:token 之后，格式不固定，所以只在能解开时取 exp，
 * 取不到就按上游实测的 3 个月有效期兜底（宁可早提醒，也别永不提醒）。
 */
export function parseExpiresAt(secret, now = Date.now(), fallbackDays = 90) {
  if (!secret) return null;
  // 两种可能：JWT 的 payload，或整段就是 base64 JSON
  const candidates = [];
  const parts = String(secret).split('.');
  if (parts.length >= 2) candidates.push(parts[1]);
  candidates.push(String(secret));
  for (const c of candidates) {
    let json = '';
    try {
      json = Buffer.from(c, 'base64').toString('utf8');
    } catch {
      continue;
    }
    if (!json.includes('"exp"')) continue;
    try {
      const o = JSON.parse(json);
      if (Number.isFinite(o.exp)) {
        const ms = o.exp > 1e12 ? o.exp : o.exp * 1000;
        if (ms > now - 86400000) return ms;
      }
    } catch {
      /* 继续试下一个候选 */
    }
  }
  // 兜底：登录动作发生的当下 + fallbackDays
  return now + fallbackDays * 86400000;
}

/** 天 → 秒。 */
const DAY = 86400;

/**
 * 账号状态 → magpie 额度窗口。
 *
 * state 来自 /setup/state：{ account, tokenExpiresAt, model, models, apiKeyMasked, ... }。
 * 这里只把"真的能指导路由"的东西变成窗口：
 *   · 令牌有效期 —— 唯一的硬性约束，到期就必须重新登录
 *   · 账号本身 —— 作为说明文字，让卡片上认得出是谁
 * 上游套餐不是按次计费的，所以不造 used/limit（文档明确说没有就不要传，
 * 传 0 会被路由当成"用得最少"优先选）。
 */
export function usageWindows(state, now = Date.now()) {
  const windows = [];
  const expMs = state?.tokenExpiresAt ? Date.parse(state.tokenExpiresAt) : 0;
  if (Number.isFinite(expMs) && expMs > 0) {
    const resetSecs = Math.max(0, Math.round((expMs - now) / 1000));
    windows.push({
      name: '令牌有效期',
      // 不给 used / limit：上游不按次计费，传 0 会被路由当成"用得最少"优先选。
      // 只给展示与"何时到期"，路由不读它（aside: true）。
      span: 90 * DAY,
      resetsAt: new Date(expMs).toISOString(),
      resetSecs,
      display: `到期 ${new Date(expMs).toISOString().slice(0, 10)}`,
      aside: true,
    });
  }
  if (state?.account) {
    windows.push({ name: '账号', display: String(state.account), aside: true });
  }
  return windows;
}

/**
 * 是否需要重新登录。
 * 令牌到期 / 没配令牌 / 上游 401 —— 都归纳成同一件事：让人重新贴一次。
 */
export function needsSignIn(state, now = Date.now()) {
  if (!state) return true;
  if (!state.account) return true;
  const expMs = state.tokenExpiresAt ? Date.parse(state.tokenExpiresAt) : 0;
  if (!Number.isFinite(expMs) || expMs <= 0) return false; // 拿不到到期时间不妄判
  return expMs - now < 60 * 1000;
}

/** 让人照着做的一句话。 */
export const SIGN_IN_HINT = 'mc-loud-proxy 的上游令牌已过期，请用 TokenCatcher 重新抓一次，再把文本粘进登录框';

/** 带 signIn 标记的错误：magpie 看到就把账号标成需要重新登录。 */
export function failedSignIn(msg = SIGN_IN_HINT) {
  return Object.assign(new Error(msg), { signIn: 'expired' });
}

/**
 * /setup/models 的返回 → magpie 模型表。
 *
 * input:  { models: [{ code, name, current }], modelsSource, ... }
 *         modelsSource: 'account' = 账号实有列表，'catalog' = 内置表
 * return: { [id]: OpenCode Model }
 *
 * 目录里没有这些模型 id，所以 limit/能力都写我们实测的值：
 *   上游 maxInputLength 给了输入上限；输出统一按 32k（上游不区分模型）。
 *   全部支持思考与流式（/v1/models 里每个模型都带 reasoning:true）。
 */
export function normalizeModels(payload, base = {}) {
  const list = Array.isArray(payload?.models) ? payload.models : [];
  const out = {};
  for (const m of list) {
    const id = trim(m?.code ?? m?.id);
    if (!id) continue;
    out[id] = {
      ...base,
      id,
      name: trim(m?.name) || id,
      limit: { context: 128000, output: 32000 },
      capabilities: { reasoning: true, toolcall: false, attachment: true, input: { text: true } },
      cost: { input: 0, output: 0 },
      // 上游按套餐免费提供，不是按 token 计费
      free: true,
      tag: payload?.modelsSource === 'catalog' ? '内置表' : undefined,
    };
  }
  return out;
}

/**
 * 算一次请求的头。
 * mc-loud-proxy 自己有 apiKey（可空，空 = 不鉴权），设了才带。
 * 不需要带上游令牌：代理自己持有，magpie 只持有"能进代理的钥匙"。
 */
export function authHeaders({ apiKey } = {}) {
  const h = {};
  const key = trim(apiKey);
  if (key) h.authorization = /^(Bearer|Basic)\s/i.test(key) ? key : "Bearer " + key;
  return h;
}

/** 供测试与页面复用：怎么把用户粘贴的文本变成凭据。 */
export const _internals = { findAccount, CN_MOBILE, TOKEN_KEYS };

