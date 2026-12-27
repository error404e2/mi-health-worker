// mi-health-worker: Cloudflare Worker for Xiaomi Mi Fitness (CN) -> MCP & REST API
// Based on audited protocol from Zhou-Ruichen/mi-health-mcp & Misty02600/mi-fitness-python (GPL-3.0)

const PROTOCOL_VERSION = "2024-11-05";
const TOKEN_KEY = "mi_fitness_token";
const LOGIN_SESSION_KEY = "mi_fitness_login_session";

const XIAOMI_QR_LOGIN_URL = "https://account.xiaomi.com/longPolling/loginUrl";
const STS_HEALTH_URL = "https://sts-hlth.io.mi.com/healthapp/sts";
const HEALTH_API_BASE = "https://hlth.io.mi.com";
const SERVICE_SID = "miothealth";

const RELATIVES_LIST_PATH = "/app/v1/relatives/get_relative_list";
const RELATIVES_LATEST_PATH = "/app/v1/relatives/get_latest_data";
const SELF_FITNESS_BY_TIME_PATH = "/app/v1/data/get_fitness_data_by_time";
const SELF_SPORT_BY_TIME_PATH = "/app/v1/data/get_sport_records_by_time";

const API_USER_AGENT = "Android-12-3.53.1-vivo-V2284A";
const LOGIN_USER_AGENT = "Dalvik/2.1.0 (Linux; U; Android 12; V2284A Build/ab8c0d1.1) APP/mi.health APPV/353001 MK/VjIyODRB SDKV/5.3.0.release.68 CPN/com.mi.health PassportSDK/";
const CST_OFFSET = 8 * 3600;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}
function base64ToBytes(val) {
  const bin = atob(String(val).replace(/\s/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function rc4Crypt(key, data, skip = 1024) {
  const s = new Uint8Array(256);
  for (let i = 0; i < 256; i++) s[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + s[i] + key[i % key.length]) & 0xff;
    [s[i], s[j]] = [s[j], s[i]];
  }
  let i = 0;
  j = 0;
  const next = () => {
    i = (i + 1) & 0xff;
    j = (j + s[i]) & 0xff;
    [s[i], s[j]] = [s[j], s[i]];
    return s[(s[i] + s[j]) & 0xff];
  };
  for (let k = 0; k < skip; k++) next();
  const out = new Uint8Array(data.length);
  for (let k = 0; k < data.length; k++) out[k] = data[k] ^ next();
  return out;
}
async function digest(alg, data) {
  return new Uint8Array(await crypto.subtle.digest(alg, data));
}
async function sha1Base64(msg) {
  return bytesToBase64(await digest("SHA-1", encoder.encode(msg)));
}
function generateNonce() {
  const nonce = new Uint8Array(12);
  nonce.set(crypto.getRandomValues(new Uint8Array(8)), 0);
  new DataView(nonce.buffer).setUint32(8, Math.floor(Date.now() / 60000), false);
  return bytesToBase64(nonce);
}
async function computeSignedNonce(ssecurity, nonce) {
  const a = base64ToBytes(ssecurity), b = base64ToBytes(nonce);
  const m = new Uint8Array(a.length + b.length);
  m.set(a, 0); m.set(b, a.length);
  return bytesToBase64(await digest("SHA-256", m));
}
function sigMessage(method, path, params, signedNonce) {
  const p = path.startsWith("/") ? path : "/" + path;
  const parts = [method.toUpperCase(), p];
  for (const k of Object.keys(params).sort()) parts.push(k + "=" + params[k]);
  parts.push(signedNonce);
  return parts.join("&");
}
async function buildEncryptedParams(method, path, ssecurity, params) {
  const nonce = generateNonce();
  const signedNonce = await computeSignedNonce(ssecurity, nonce);
  const raw = {};
  if (params && Object.keys(params).length > 0) raw.data = JSON.stringify(params);
  raw.rc4_hash__ = await sha1Base64(sigMessage(method, path, raw, signedNonce));
  const entries = Object.entries(raw).sort(([a], [b]) => a.localeCompare(b));
  const encoded = entries.map(([, v]) => encoder.encode(v));
  const total = encoded.reduce((n, b) => n + b.length, 0);
  const combined = new Uint8Array(total);
  let off = 0;
  for (const b of encoded) { combined.set(b, off); off += b.length; }
  const enc = rc4Crypt(base64ToBytes(signedNonce), combined);
  const encrypted = {};
  off = 0;
  entries.forEach(([k], idx) => {
    encrypted[k] = bytesToBase64(enc.subarray(off, off + encoded[idx].length));
    off += encoded[idx].length;
  });
  const signature = await sha1Base64(sigMessage(method, path, encrypted, signedNonce));
  return { ...encrypted, signature, _nonce: nonce };
}
async function decryptResponse(ssecurity, nonce, ciphertext) {
  const signedNonce = await computeSignedNonce(ssecurity, nonce);
  const plain = decoder.decode(rc4Crypt(base64ToBytes(signedNonce), base64ToBytes(ciphertext)));
  try { return JSON.parse(plain); } catch { return plain; }
}
async function timingSafeEqualStr(a, b) {
  const [ha, hb] = await Promise.all([
    digest("SHA-256", encoder.encode(String(a || ""))),
    digest("SHA-256", encoder.encode(String(b || ""))),
  ]);
  if (typeof crypto.subtle.timingSafeEqual === "function") return crypto.subtle.timingSafeEqual(ha, hb);
  let d = 0;
  for (let i = 0; i < ha.length; i++) d |= ha[i] ^ hb[i];
  return d === 0;
}

function assertXiaomiUrl(val) {
  const u = new URL(val);
  const ok = u.protocol === "https:" && (u.hostname === "xiaomi.com" || u.hostname.endsWith(".xiaomi.com") || u.hostname === "mi.com" || u.hostname.endsWith(".mi.com"));
  if (!ok) throw new Error("不受信任的小米登录域名");
  return u;
}
function parseMiJson(text) {
  return JSON.parse(text.startsWith("&&&START&&&") ? text.slice(11) : text);
}
function extractCookies(headers) {
  const out = {};
  const list = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : (headers.get("set-cookie") ? [headers.get("set-cookie")] : []);
  for (const h of list) {
    const re = /(?:^|,\s*)([^=;,\s]+)=([^;,\s]*)/g;
    let m;
    while ((m = re.exec(h)) !== null) {
      if (!["path", "expires", "domain", "samesite", "max-age"].includes(m[1].toLowerCase())) out[m[1]] = m[2];
    }
  }
  return out;
}
function cookieHeader(c) {
  return Object.entries(c).filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => k + "=" + v).join("; ");
}
function randomDeviceId() {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return "an_" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}
function parseVal(v) {
  if (v && typeof v === "object") return v;
  if (typeof v === "string" && v) { try { return JSON.parse(v); } catch {} }
  return {};
}
function num(v) { const n = Number(v); return v !== null && v !== undefined && v !== "" && Number.isFinite(n) ? n : null; }
function localDate(ts, off = CST_OFFSET) { return ts > 0 ? new Date((ts + off) * 1000).toISOString().slice(0, 10) : null; }
function queryWindow(days) {
  const nowSec = Math.floor(Date.now() / 1000);
  const start = nowSec - Math.max(1, Math.min(30, Number(days) || 1)) * 86400 - 18 * 3600;
  return { start, end: nowSec + 18 * 3600 };
}

async function loadToken(env) {
  const raw = await env.MI_HEALTH_KV.get(TOKEN_KEY);
  return raw ? JSON.parse(raw) : null;
}

async function encryptedRequest(token, method, path, params = {}) {
  const enc = await buildEncryptedParams(method, path, token.ssecurity, params);
  const url = new URL(path, HEALTH_API_BASE);
  const headers = {
    "User-Agent": API_USER_AGENT,
    region_tag: "cn",
    handleparams: "true",
    Cookie: cookieHeader({ cUserId: token.c_user_id, serviceToken: token.service_token }),
  };
  const opts = { method, headers, signal: AbortSignal.timeout(25000) };
  if (method === "GET") {
    for (const [k, v] of Object.entries(enc)) url.searchParams.set(k, v);
  } else {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    opts.body = new URLSearchParams(enc).toString();
  }
  const resp = await fetch(url, opts);
  const body = await resp.text();
  if (resp.status === 401 || resp.status === 403) throw new Error("小米会话已过期，请重新登录");
  if (!resp.ok) throw new Error("小米接口请求失败 HTTP " + resp.status);
  const data = await decryptResponse(token.ssecurity, enc._nonce, body);
  if (!data || typeof data !== "object") throw new Error("小米接口响应解密异常");
  if (Number(data.code ?? -1) !== 0) throw new Error("小米接口错误 code=" + data.code + " " + (data.message || data.msg || ""));
  return data.result || {};
}

async function fetchSelfPaged(token, path, baseParams, listKey) {
  const items = [];
  const seen = new Set();
  let nextKey;
  while (true) {
    const res = await encryptedRequest(token, "POST", path, nextKey ? { ...baseParams, next_key: nextKey } : baseParams);
    if (Array.isArray(res[listKey])) items.push(...res[listKey]);
    if (!res.has_more || !res.next_key || seen.has(res.next_key)) break;
    seen.add(res.next_key);
    nextKey = res.next_key;
  }
  return items;
}

async function startQrLogin(env) {
  const deviceId = randomDeviceId();
  const url = new URL(XIAOMI_QR_LOGIN_URL);
  const now = Date.now();
  const qs = { _qrsize: "480", qs: "%3Fsid%3D" + SERVICE_SID + "%26_json%3Dtrue", callback: STS_HEALTH_URL, _hasLogo: "false", sid: SERVICE_SID, serviceParam: "", _locale: "zh_CN", _dc: String(now) };
  for (const [k, v] of Object.entries(qs)) url.searchParams.set(k, v);
  const resp = await fetch(url, { method: "GET", redirect: "manual", headers: { "User-Agent": LOGIN_USER_AGENT, "Content-Type": "application/x-www-form-urlencoded", Cookie: "deviceId=" + deviceId } });
  const data = parseMiJson(await resp.text());
  if (!data.loginUrl || !data.lp) throw new Error("获取小米登录二维码失败");
  assertXiaomiUrl(data.loginUrl);
  assertXiaomiUrl(data.lp);
  const timeout = Math.max(60, Math.min(Number(data.timeout) || 300, 300));
  const expiresAt = new Date(now + timeout * 1000).toISOString();
  await env.MI_HEALTH_KV.put(LOGIN_SESSION_KEY, JSON.stringify({
    login_url: data.loginUrl, long_polling_url: data.lp, device_id: deviceId,
    cookies: { deviceId, ...extractCookies(resp.headers) }, expires_at: expiresAt,
  }), { expirationTtl: timeout + 60 });
  return { status: "pending", loginUrl: data.loginUrl, ...(data.qr ? { qr_url: data.qr } : {}), expires_at: expiresAt, message: "请用手机「设置 > 小米账号 > 扫一扫」或小米运动健康 App 扫描二维码，扫完后调用 health_login_poll" };
}

async function pollQrLogin(env) {
  const raw = await env.MI_HEALTH_KV.get(LOGIN_SESSION_KEY);
  if (!raw) return { status: "missing", message: "无待处理扫码会话，请先调用 health_login_start" };
  const session = JSON.parse(raw);
  if (Date.parse(session.expires_at) <= Date.now()) {
    await env.MI_HEALTH_KV.delete(LOGIN_SESSION_KEY);
    return { status: "expired", message: "二维码已过期，请重新调用 health_login_start" };
  }
  let resp;
  try {
    resp = await fetch(assertXiaomiUrl(session.long_polling_url), {
      method: "GET", redirect: "manual",
      headers: { "User-Agent": LOGIN_USER_AGENT, Cookie: cookieHeader(session.cookies || {}) },
      signal: AbortSignal.timeout(25000),
    });
  } catch (e) {
    if (e?.name === "TimeoutError" || e?.name === "AbortError") return { status: "pending", message: "等待扫码确认中，请稍后再次调用 health_login_poll" };
    throw e;
  }
  if (!resp.ok) return { status: "pending", message: "尚未确认扫码，请稍后再次调用 health_login_poll" };
  const data = parseMiJson(await resp.text());
  if (!data.ssecurity || !data.userId || !data.location) return { status: "pending", message: "尚未确认扫码，请稍后再次调用 health_login_poll" };
  const cookies = { ...(session.cookies || {}), ...extractCookies(resp.headers), deviceId: session.device_id, userId: String(data.userId), passToken: data.passToken || "" };
  const locResp = await fetch(assertXiaomiUrl(data.location), { method: "GET", redirect: "manual", headers: { "User-Agent": LOGIN_USER_AGENT, Cookie: cookieHeader(cookies) } });
  const locCookies = extractCookies(locResp.headers);
  let serviceToken = locCookies.serviceToken || cookies.serviceToken || "";
  if (!serviceToken && locResp.headers.get("location")) {
    try { serviceToken = new URL(locResp.headers.get("location"), data.location).searchParams.get("serviceToken") || ""; } catch {}
  }
  if (!serviceToken) throw new Error("未能取得 serviceToken，请重新扫码");
  try {
    const sts = new URL(STS_HEALTH_URL);
    for (const [k, v] of Object.entries({ d: session.device_id, ticket: "0", pwd: "0", p_ts: String(Date.now()), fid: "0", p_lm: "2", p_ur: "CN" })) sts.searchParams.set(k, v);
    await fetch(sts, { method: "GET", redirect: "manual", headers: { "User-Agent": LOGIN_USER_AGENT, Cookie: cookieHeader({ ...cookies, ...locCookies }) } });
  } catch {}
  const token = { user_id: String(data.userId), c_user_id: data.cUserId || "", service_token: serviceToken, ssecurity: data.ssecurity, device_id: session.device_id, updated_at: new Date().toISOString() };
  await env.MI_HEALTH_KV.put(TOKEN_KEY, JSON.stringify(token));
  await env.MI_HEALTH_KV.delete(LOGIN_SESSION_KEY);
  return { status: "logged_in", user_id: token.user_id, updated_at: token.updated_at };
}

function compactHeart(items) {
  const byDate = new Map();
  for (const it of items) {
    const v = parseVal(it.value);
    const bpm = num(v.bpm);
    const ts = num(it.time) || num(v.time) || 0;
    const d = localDate(ts, num(it.zone_offset) ?? CST_OFFSET);
    if (!d || bpm === null || bpm <= 0) continue;
    const row = byDate.get(d) || { date: d, sample_count: 0, total: 0, min_hr: bpm, max_hr: bpm, latest_hr: { bpm, time: ts } };
    row.sample_count++; row.total += bpm;
    row.min_hr = Math.min(row.min_hr, bpm); row.max_hr = Math.max(row.max_hr, bpm);
    if (ts >= row.latest_hr.time) row.latest_hr = { bpm, time: ts, time_iso: new Date((ts + CST_OFFSET) * 1000).toISOString().replace("Z", "+08:00") };
    byDate.set(d, row);
  }
  return [...byDate.values()].sort((a, b) => a.date.localeCompare(b.date)).map(({ total, ...r }) => ({ ...r, avg_hr: Math.round((total / r.sample_count) * 10) / 10 }));
}
function compactSteps(items) {
  const byDate = new Map();
  for (const it of items) {
    const v = parseVal(it.value);
    const ts = num(it.time) || num(v.time) || 0;
    const d = localDate(ts, num(it.zone_offset) ?? CST_OFFSET);
    if (!d) continue;
    const row = byDate.get(d) || { date: d, steps: 0, distance: 0, calories: 0, latest_time: 0 };
    row.steps += num(v.steps) || 0; row.distance += num(v.distance) || 0; row.calories += num(v.calories) || 0;
    row.latest_time = Math.max(row.latest_time, ts);
    byDate.set(d, row);
  }
  return [...byDate.values()].sort((a, b) => a.date.localeCompare(b.date));
}
function compactSleep(items) {
  const byDate = new Map();
  for (const it of items) {
    const v = parseVal(it.value);
    const wake = num(v.wake_up_time) || num(v.device_wake_up_time) || num(it.time) || 0;
    const d = localDate(wake, num(it.zone_offset) ?? CST_OFFSET);
    if (!d) continue;
    const dur = num(v.duration) || num(v.total_duration) || 0;
    const prev = byDate.get(d);
    if (!prev || dur > prev.duration_minutes) {
      byDate.set(d, {
        date: d, duration_minutes: dur,
        deep_minutes: num(v.sleep_deep_duration) ?? num(v.deep_duration),
        light_minutes: num(v.sleep_light_duration) ?? num(v.light_duration),
        rem_minutes: num(v.sleep_rem_duration) ?? num(v.rem_duration),
        awake_minutes: num(v.sleep_awake_duration) ?? num(v.awake_duration),
        bedtime: num(v.bedtime), wake_up_time: wake, sleep_score: num(v.sleep_score),
      });
    }
  }
  return [...byDate.values()].sort((a, b) => a.date.localeCompare(b.date));
}
function compactSpo2(items) {
  const byDate = new Map();
  for (const it of items) {
    const v = parseVal(it.value);
    const spo2 = num(v.spo2);
    const ts = num(it.time) || num(v.time) || 0;
    const d = localDate(ts, num(it.zone_offset) ?? CST_OFFSET);
    if (!d || spo2 === null || spo2 <= 0) continue;
    const row = byDate.get(d) || { date: d, min_spo2: spo2, max_spo2: spo2, latest_spo2: { spo2, time: ts } };
    row.min_spo2 = Math.min(row.min_spo2, spo2); row.max_spo2 = Math.max(row.max_spo2, spo2);
    if (ts >= row.latest_spo2.time) row.latest_spo2 = { spo2, time: ts, time_iso: new Date((ts + CST_OFFSET) * 1000).toISOString().replace("Z", "+08:00") };
    byDate.set(d, row);
  }
  return [...byDate.values()].sort((a, b) => a.date.localeCompare(b.date));
}

async function requireToken(env) {
  const token = await loadToken(env);
  if (!token) throw new Error("尚未登录小米账号，请先完成扫码登录");
  return token;
}

async function queryLatest(env, args = {}) {
  const token = await requireToken(env);
  if (args.target === "relative" && args.relative_uid) {
    const res = await encryptedRequest(token, "GET", RELATIVES_LATEST_PATH, { relative_uid: String(args.relative_uid) });
    return { target: "relative", relative_uid: String(args.relative_uid), latest_data_time: res.latest_data_time || 0, raw_items: (res.data_list || []).map((x) => ({ key: x.key, time: x.time, value: parseVal(x.value) })) };
  }
  const w1 = queryWindow(1), w2 = queryWindow(2);
  const [heart, steps, sleep, spo2] = await Promise.all([
    fetchSelfPaged(token, SELF_FITNESS_BY_TIME_PATH, { start_time: w1.start, end_time: w1.end, key: "heart_rate" }, "data_list"),
    fetchSelfPaged(token, SELF_FITNESS_BY_TIME_PATH, { start_time: w1.start, end_time: w1.end, key: "steps" }, "data_list"),
    fetchSelfPaged(token, SELF_FITNESS_BY_TIME_PATH, { start_time: w2.start, end_time: w2.end, key: "sleep" }, "data_list"),
    fetchSelfPaged(token, SELF_FITNESS_BY_TIME_PATH, { start_time: w1.start, end_time: w1.end, key: "spo2" }, "data_list").catch(() => []),
  ]);
  const ch = compactHeart(heart), cs = compactSteps(steps), csl = compactSleep(sleep), csp = compactSpo2(spo2);
  return {
    target: "self", user_id: token.user_id,
    heart_rate: ch[ch.length - 1] || null,
    steps: cs[cs.length - 1] || null,
    sleep: csl[csl.length - 1] || null,
    spo2: csp[csp.length - 1] || null,
  };
}

const TOOLS = [
  { name: "health_login_start", description: "生成小米账号扫码登录二维码（有效期约5分钟），扫码后调用 health_login_poll 完成登录", inputSchema: { type: "object", properties: {} } },
  { name: "health_login_poll", description: "轮询小米扫码登录状态，扫码确认后自动换取并缓存健康接口会话", inputSchema: { type: "object", properties: {} } },
  { name: "health_me", description: "查看当前登录的小米账号 ID 与会话状态", inputSchema: { type: "object", properties: {} } },
  { name: "health_relatives", description: "列出当前小米账号已绑定的亲友列表（获取 relative_uid）", inputSchema: { type: "object", properties: {} } },
  { name: "health_latest", description: "获取最新健康快照（心率、步数、血氧、最近一次睡眠）。默认查本人，传 target=relative 和 relative_uid 可查亲友", inputSchema: { type: "object", properties: { target: { type: "string", enum: ["self", "relative"] }, relative_uid: { type: "string" } } } },
  { name: "health_heart", description: "查询本人最近 N 天（1-30）每日心率统计（均/最低/最高/最新心率）", inputSchema: { type: "object", properties: { days: { type: "integer", minimum: 1, maximum: 30, default: 7 } } } },
  { name: "health_sleep", description: "查询本人最近 N 天（1-30）每日睡眠分期与时长摘要", inputSchema: { type: "object", properties: { days: { type: "integer", minimum: 1, maximum: 30, default: 7 } } } },
  { name: "health_steps", description: "查询本人最近 N 天（1-30）每日步数、距离和卡路里", inputSchema: { type: "object", properties: { days: { type: "integer", minimum: 1, maximum: 30, default: 7 } } } },
  { name: "health_spo2", description: "查询本人最近 N 天（1-30）每日血氧（SpO2）记录", inputSchema: { type: "object", properties: { days: { type: "integer", minimum: 1, maximum: 30, default: 7 } } } },
  { name: "health_workouts", description: "查询本人最近 N 天（1-30）运动记录", inputSchema: { type: "object", properties: { days: { type: "integer", minimum: 1, maximum: 30, default: 14 } } } },
];

async function callTool(name, args, env) {
  if (name === "health_login_start") return startQrLogin(env);
  if (name === "health_login_poll") return pollQrLogin(env);
  if (name === "health_me") {
    const t = await loadToken(env);
    return t ? { logged_in: true, user_id: t.user_id, updated_at: t.updated_at } : { logged_in: false };
  }
  if (name === "health_relatives") {
    const t = await requireToken(env);
    const res = await encryptedRequest(t, "GET", RELATIVES_LIST_PATH);
    return { relatives: (res.relative_list || []).map((r) => ({ relative_uid: String(r.relative_uid), relative_note: r.relative_note || "", nickname: r.nickname || "" })) };
  }
  if (name === "health_latest") return queryLatest(env, args);
  const t = await requireToken(env);
  const w = queryWindow(args?.days || 7);
  if (name === "health_heart") return { records: compactHeart(await fetchSelfPaged(t, SELF_FITNESS_BY_TIME_PATH, { start_time: w.start, end_time: w.end, key: "heart_rate" }, "data_list")) };
  if (name === "health_sleep") return { records: compactSleep(await fetchSelfPaged(t, SELF_FITNESS_BY_TIME_PATH, { start_time: w.start, end_time: w.end, key: "sleep" }, "data_list")) };
  if (name === "health_steps") return { records: compactSteps(await fetchSelfPaged(t, SELF_FITNESS_BY_TIME_PATH, { start_time: w.start, end_time: w.end, key: "steps" }, "data_list")) };
  if (name === "health_spo2") return { records: compactSpo2(await fetchSelfPaged(t, SELF_FITNESS_BY_TIME_PATH, { start_time: w.start, end_time: w.end, key: "spo2" }, "data_list")) };
  if (name === "health_workouts") {
    const list = await fetchSelfPaged(t, SELF_SPORT_BY_TIME_PATH, { start_time: w.start, end_time: w.end, limit: 50 }, "sport_records");
    return { workouts: list.map((x) => ({ time: x.time, category: x.category || x.key, value: parseVal(x.value) })) };
  }
  throw new Error("未知工具: " + name);
}

function jsonResp(val, status = 200) {
  return new Response(JSON.stringify(val), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } });
}

function extractHeaderToken(req) {
  const candidates = [
    req.headers.get("Authorization"),
    req.headers.get("X-API-Key"),
    req.headers.get("X-Auth-Token"),
    req.headers.get("X-Token"),
  ].filter(Boolean);
  for (const raw of candidates) {
    const cleaned = String(raw).trim().replace(/^(?:Bearer\s+)+/i, "").replace(/^["']|["']$/g, "").trim();
    if (cleaned) return cleaned;
  }
  return "";
}

async function isAuthorized(req, url, env) {
  const hdrToken = extractHeaderToken(req);
  if (hdrToken && await timingSafeEqualStr(hdrToken, env.AUTH_TOKEN.trim())) return true;
  if (env.CONNECTOR_TOKEN && url.searchParams.get("token")) {
    return timingSafeEqualStr(url.searchParams.get("token").trim(), env.CONNECTOR_TOKEN.trim());
  }
  return false;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/" || url.pathname === "/health") {
      return jsonResp({ ok: true, service: "mi-health-mcp", endpoints: ["/mcp", "/api/latest", "/api/session"] });
    }
    if (!env.AUTH_TOKEN) return jsonResp({ error: "AUTH_TOKEN not configured" }, 500);
    if (!(await isAuthorized(request, url, env))) return jsonResp({ error: "unauthorized" }, 401);

    if (url.pathname === "/api/session" && request.method === "POST") {
      const body = await request.json().catch(() => null);
      if (!body || !body.user_id || !body.service_token || !body.ssecurity) {
        return jsonResp({ ok: false, error: "missing user_id / service_token / ssecurity" }, 400);
      }
      const token = {
        user_id: String(body.user_id),
        c_user_id: String(body.c_user_id || ""),
        service_token: String(body.service_token),
        ssecurity: String(body.ssecurity),
        device_id: String(body.device_id || randomDeviceId()),
        updated_at: new Date().toISOString(),
      };
      await env.MI_HEALTH_KV.put(TOKEN_KEY, JSON.stringify(token));
      return jsonResp({ ok: true, user_id: token.user_id, updated_at: token.updated_at });
    }

    if (url.pathname === "/api/latest" && request.method === "GET") {
      try {
        const target = url.searchParams.get("target") || "self";
        const relative_uid = url.searchParams.get("relative_uid") || undefined;
        return jsonResp(await queryLatest(env, { target, relative_uid }));
      } catch (e) {
        return jsonResp({ ok: false, error: String(e?.message || "query failed") }, 500);
      }
    }

    if (url.pathname !== "/mcp") return jsonResp({ error: "not found" }, 404);
    if (request.method !== "POST") return jsonResp({ error: "method not allowed" }, 405);

    const msg = await request.json().catch(() => null);
    if (!msg || msg.jsonrpc !== "2.0") return jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request" } });
    const { id, method, params = {} } = msg;
    if (method === "notifications/initialized") return new Response(null, { status: 202 });
    if (method === "ping") return jsonResp({ jsonrpc: "2.0", id, result: {} });
    if (method === "initialize") {
      return jsonResp({
        jsonrpc: "2.0", id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "mi-health-mcp", version: "1.2.0" },
          instructions: "查询小米运动健康数据（心率、血氧、睡眠、步数、运动）。未登录时先调用 health_login_start 获取二维码，用户扫码后调用 health_login_poll 完成登录。",
        },
      });
    }
    if (method === "tools/list") return jsonResp({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
    if (method === "tools/call") {
      try {
        const value = await callTool(params.name, params.arguments || {}, env);
        return jsonResp({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(value) }] } });
      } catch (e) {
        return jsonResp({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify({ ok: false, error: String(e?.message || "请求失败") }) }], isError: true } });
      }
    }
    if (id === undefined || id === null) return new Response(null, { status: 202 });
    return jsonResp({ jsonrpc: "2.0", id, error: { code: -32601, message: "method not found" } });
  },
};
