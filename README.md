# magpie-mc-loud-proxy

把**中国移动云盘内置 AI** 变成一个 magpie 供应商。装上之后 `mc-loud-proxy/<模型>` 会和其他供应商一样出现在模型选择器里。

**不需要先跑任何脚本、不占端口、不需要 bash** —— 整条代理链内嵌在 magpie 宿主进程里，凭据在 magpie 里登录一次就够。

**上游内核**来自 [lzp665/mc-loud-proxy](https://github.com/lzp665/mc-loud-proxy)（`server.mjs` 是它的原样 vendored 副本）。本插件只做「把它接进 magpie 供应商」这一层。

> **使用须知**：这是本地协议转换工具，仅可用于你自己拥有合法使用权的账号。不含任何绕过鉴权的能力。上游接口未公开，使用可能违反其服务条款，后果由使用者自行承担。按"现状"提供，无担保。

## 安装

```bash
magpie plugin add .
magpie plugin login mc-loud-proxy    
```

## 令牌

把`Authorization` **整串**（形如 `Basic cGM6MTc4...`）贴进登录框。

## 文件

```
.
├── package.json
├── index.mjs     magpie 钩子（登录 / 模型 / 对话 / 额度卡片）
├── lib.mjs       纯逻辑：令牌解析、到期时间、模型映射
└── server.mjs    上游内核（vendored）
```

## 上游更新

把上游项目新的 `server.mjs` 覆盖到同目录即可。本插件只依赖它导出的 `dispatch` / `CFG` / `persistConfig` / `parseAuthorization` 四个符号。
