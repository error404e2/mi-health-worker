#!/usr/bin/env python3
"""
本地国内 IP 扫码登录小米运动健康，并把会话推送到 Cloudflare Worker (mi-health-worker)。
特性：
- 零第三方依赖（仅 Python 3 标准库）。
- 小米扫码与换 Token 阶段强制走本地直连（绕过系统代理，避免海外异地风控）。
- 推送到 Cloudflare Workers 阶段自动走系统代理（或 HTTPS_PROXY），网络失败支持回车重试。
"""
import http.cookiejar
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

LOGIN_UA = (
    "Dalvik/2.1.0 (Linux; U; Android 12; V2284A Build/ab8c0d1.1) "
    "APP/mi.health APPV/353001 MK/VjIyODRB "
    "SDKV/5.3.0.release.68 CPN/com.mi.health PassportSDK/"
)
SERVICE_SID = "miothealth"
STS_URL = "https://sts-hlth.io.mi.com/healthapp/sts"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def parse_mi_json(raw: bytes) -> dict:
    text = raw.decode("utf-8", errors="replace")
    if text.startswith("&&&START&&&"):
        text = text[11:]
    return json.loads(text)


def push_to_worker(worker_url: str, token: str, payload: bytes):
    while True:
        try:
            push_req = urllib.request.Request(
                f"{worker_url}/api/session",
                data=payload,
                method="POST",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "User-Agent": "mi-health-local-login/1.2",
                },
            )
            with urllib.request.urlopen(push_req, timeout=25) as resp:
                print("✓ 已写入 Cloudflare Worker:", resp.read().decode("utf-8"))
            break
        except Exception as e:
            print(f"\n✗ 推送到 Cloudflare Worker 失败: {e}")
            print("提示：国内直连 workers.dev 会被重置（SSL EOF），请打开电脑代理（系统代理或 TUN 模式）后按回车重试...")
            input(">> 按回车重试推送（Ctrl+C 退出）: ")

    print("正在验证拉取最新健康数据...")
    try:
        test_req = urllib.request.Request(
            f"{worker_url}/api/latest",
            headers={
                "Authorization": f"Bearer {token}",
                "User-Agent": "mi-health-local-login/1.2",
            },
        )
        with urllib.request.urlopen(test_req, timeout=30) as resp:
            print("✓ 最新数据预览:", resp.read().decode("utf-8")[:500])
    except Exception as e:
        print(f"预览请求异常（但会话已写入 KV，可直接通过 MCP 测试 health_latest）: {e}")


def main():
    worker_url = os.environ.get("MI_HEALTH_WORKER_URL", "").strip().rstrip("/")
    if not worker_url:
        worker_url = input("请输入你的 Worker 地址（如 https://mi-health-mcp.<subdomain>.workers.dev）: ").strip().rstrip("/")
    if not worker_url.startswith("http"):
        print("Worker 地址无效，已退出")
        sys.exit(1)

    token = os.environ.get("MI_HEALTH_AUTH_TOKEN", "").strip()
    if not token:
        token = input("请输入 Worker AUTH_TOKEN: ").strip()
    if not token:
        print("缺少 AUTH_TOKEN，已退出")
        sys.exit(1)

    # 小米登录阶段强制直连（空 ProxyHandler 绕过系统代理），保证国内本地 IP
    cj = http.cookiejar.CookieJar()
    mi_opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(cj),
        NoRedirect(),
    )
    device_id = "an_" + secrets.token_hex(16)

    now_ms = int(time.time() * 1000)
    qs = urllib.parse.urlencode({
        "_qrsize": "480",
        "qs": f"%3Fsid%3D{SERVICE_SID}%26_json%3Dtrue",
        "callback": STS_URL,
        "_hasLogo": "false",
        "sid": SERVICE_SID,
        "serviceParam": "",
        "_locale": "zh_CN",
        "_dc": str(now_ms),
    })
    url = f"https://account.xiaomi.com/longPolling/loginUrl?{qs}"
    req = urllib.request.Request(url, headers={
        "User-Agent": LOGIN_UA,
        "Cookie": f"deviceId={device_id}",
    })
    with mi_opener.open(req, timeout=20) as resp:
        data = parse_mi_json(resp.read())

    qr_url = data.get("qr") or data.get("loginUrl")
    lp_url = data.get("lp")
    if not qr_url or not lp_url:
        print("获取二维码失败:", data)
        sys.exit(1)

    print("\n=== 请用手机「设置 → 小米账号 → 扫一扫」或小米运动健康 App 扫码 ===")
    print("二维码地址:", qr_url)
    try:
        webbrowser.open(qr_url)
    except Exception:
        pass

    print("等待手机扫码并点击「确认登录」（最长 4 分钟）...")
    lp_data = None
    deadline = time.time() + 240
    while time.time() < deadline:
        try:
            lp_req = urllib.request.Request(lp_url, headers={"User-Agent": LOGIN_UA})
            with mi_opener.open(lp_req, timeout=60) as resp:
                cand = parse_mi_json(resp.read())
                if cand.get("ssecurity") and cand.get("userId") and cand.get("location"):
                    lp_data = cand
                    break
        except urllib.error.HTTPError as e:
            if e.code in (408, 504):
                continue
            print(f"轮询状态 HTTP {e.code}，继续等待...")
            time.sleep(2)
        except Exception:
            time.sleep(2)

    if not lp_data:
        print("超时未确认登录，请重新运行脚本。")
        sys.exit(1)

    print(f"✓ 扫码成功！userId = {lp_data['userId']}，正在换取 serviceToken...")
    loc_req = urllib.request.Request(lp_data["location"], headers={"User-Agent": LOGIN_UA})
    service_token = ""
    try:
        with mi_opener.open(loc_req, timeout=20) as resp:
            headers = resp.headers
    except urllib.error.HTTPError as e:
        headers = e.headers

    for c in cj:
        if c.name == "serviceToken" and c.value:
            service_token = c.value
            break
    if not service_token and headers.get("Location"):
        parsed = urllib.parse.urlparse(headers.get("Location"))
        service_token = urllib.parse.parse_qs(parsed.query).get("serviceToken", [""])[0]

    if not service_token:
        print("未能换取 serviceToken，请重试。")
        sys.exit(1)

    try:
        sts_qs = urllib.parse.urlencode({
            "d": device_id, "ticket": "0", "pwd": "0",
            "p_ts": str(int(time.time() * 1000)), "fid": "0", "p_lm": "2", "p_ur": "CN",
        })
        mi_opener.open(urllib.request.Request(f"{STS_URL}?{sts_qs}", headers={"User-Agent": LOGIN_UA}), timeout=15)
    except Exception:
        pass

    payload = json.dumps({
        "user_id": str(lp_data["userId"]),
        "c_user_id": str(lp_data.get("cUserId") or ""),
        "service_token": service_token,
        "ssecurity": lp_data["ssecurity"],
        "device_id": device_id,
    }).encode("utf-8")

    push_to_worker(worker_url, token, payload)


if __name__ == "__main__":
    main()
