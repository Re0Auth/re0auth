#!/usr/bin/env python3
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ENVELOPE = {"upstream", "endpoint", "fetched_at", "request_id", "stability", "data"}


def fetch(base_url, connector, resource, token, params=None):
    path = f"/api/v1/upstreams/{connector}/{resource}"
    suffix = "?" + urllib.parse.urlencode(params, doseq=True) if params else ""
    request = urllib.request.Request(
        base_url + path + suffix,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            status = response.status
            payload = json.loads(response.read())
    except urllib.error.HTTPError as error:
        error.close()
        print(f"{connector}/{resource}\t{error.code}\tFAIL")
        return None, False
    except (OSError, ValueError):
        print(f"{connector}/{resource}\t0\tFAIL")
        return None, False

    valid = (
        status == 200
        and isinstance(payload, dict)
        and set(payload) == ENVELOPE
        and payload["upstream"] == connector
        and payload["endpoint"] == resource
    )
    print(f"{connector}/{resource}\t{status}\t{'OK' if valid else 'FAIL'}")
    return payload, valid


def device_access_token(base_url, client_id):
    fields = {
        "client_id": client_id,
        "scope": "openid maimai.diving_fish.read maimai.lxns.read",
    }
    secret = os.environ.get("RE0AUTH_TEST_CLIENT_SECRET")
    if secret:
        fields["client_secret"] = secret

    def post(path, values):
        request = urllib.request.Request(
            base_url + path,
            data=urllib.parse.urlencode(values).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            try:
                return error.code, json.loads(error.read())
            except ValueError:
                return error.code, {}

    status, device = post("/oauth/device_authorization", fields)
    if status != 200:
        raise RuntimeError(f"设备码申请失败：HTTP {status}")
    print(f"请打开 {device.get('verification_uri_complete') or device.get('verification_uri')}")
    print(f"确认设备码：{device.get('user_code')}，批准后在终端等待")
    grant = "urn:ietf:params:oauth:grant-type:device_code"
    fields = {"grant_type": grant, "device_code": device["device_code"], "client_id": client_id}
    if secret:
        fields["client_secret"] = secret
    deadline = time.monotonic() + int(device["expires_in"])
    wait = max(int(device.get("interval", 5)), 1)
    while time.monotonic() < deadline:
        time.sleep(wait)
        status, body = post("/oauth/token", fields)
        if status == 200 and isinstance(body.get("access_token"), str):
            return body["access_token"]
        if body.get("error") == "authorization_pending":
            continue
        if body.get("error") == "slow_down":
            wait += 5
            continue
        raise RuntimeError(f"令牌交换失败：HTTP {status}")
    raise RuntimeError("设备授权已过期")


def diving_fish_fixture(payload):
    songs = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(songs, list):
        return None
    for song in songs:
        if not isinstance(song, dict):
            continue
        song_id = song.get("id")
        info = song.get("basic_info")
        if (
            isinstance(song_id, str)
            and song_id.isdecimal()
            and isinstance(info, dict)
            and isinstance(info.get("from"), str)
            and info["from"]
        ):
            return {"music_id": [int(song_id)], "version": [info["from"]]}
    return None


def lxns_chart_params(payload):
    data = payload.get("data") if isinstance(payload, dict) else None
    songs = data.get("songs") if isinstance(data, dict) else None
    for song in songs or []:
        if not isinstance(song, dict) or type(song.get("id")) is not int:
            continue
        difficulties = song.get("difficulties")
        if not isinstance(difficulties, dict):
            continue
        for song_type in ("standard", "dx"):
            for chart in difficulties.get(song_type) or []:
                if (
                    isinstance(chart, dict)
                    and chart.get("type") == song_type
                    and type(chart.get("difficulty")) is int
                    and 0 <= chart["difficulty"] <= 4
                ):
                    return {
                        "song_id": song["id"],
                        "song_type": song_type,
                        "level_index": chart["difficulty"],
                    }
    return None


def main():
    parser = argparse.ArgumentParser(description="验证水鱼和落雪资源，不输出玩家原始响应")
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--client-id", help="使用设备授权流获取临时测试令牌")
    args = parser.parse_args()
    base_url = args.base_url.rstrip("/")
    if args.client_id:
        token = device_access_token(base_url, args.client_id)
        print("设备授权成功，开始脱敏资源校验")
    else:
        token = os.environ.get("RE0AUTH_TEST_TOKEN")
    if not token:
        parser.error("请提供 --client-id，或通过 RE0AUTH_TEST_TOKEN 提供最小权限测试令牌")

    requests = [
        ("diving-fish", "records", None),
        ("diving-fish", "query_player", None),
        ("diving-fish", "music_data", None),
        ("diving-fish", "player_record", None),
        ("diving-fish", "player_plate", None),
        ("diving-fish", "rating_ranking", None),
        ("diving-fish", "chart_stats", None),
        ("lxns", "player", None),
        ("lxns", "scores", None),
        ("lxns", "user_profile", None),
        ("lxns", "bests", None),
        ("lxns", "song_list", None),
        ("lxns", "alias_list", None),
        ("lxns", "trend", None),
        ("lxns", "heatmap", None),
        ("lxns", "score_history", None),
        ("lxns", "score_ranking", None),
        ("lxns", "collections/trophies", None),
    ]

    passed = 0
    collection_list = None
    derived = {}
    for connector, resource, params in requests:
        if resource == "player_record":
            fixture = derived.get("diving-fish")
            params = {"music_id": fixture["music_id"]} if fixture else None
        elif resource == "player_plate":
            fixture = derived.get("diving-fish")
            params = {"version": fixture["version"]} if fixture else None
        elif resource in {"score_history", "score_ranking"}:
            params = derived.get("lxns")
        if params is None and resource in {
            "player_record",
            "player_plate",
            "score_history",
            "score_ranking",
        }:
            print(f"{connector}/{resource}\t0\tFAIL: 无法从曲库响应生成测试夹具")
            continue

        payload, valid = fetch(base_url, connector, resource, token, params)
        passed += int(valid)
        if valid and resource == "music_data":
            derived["diving-fish"] = diving_fish_fixture(payload)
        elif valid and resource == "song_list":
            derived["lxns"] = lxns_chart_params(payload)
        elif resource == "collections/trophies":
            collection_list = payload

    items = collection_list.get("data") if collection_list else None
    if isinstance(items, dict):
        items = items.get("items")
    selected = next(
        (item for item in items or [] if isinstance(item, dict) and isinstance(item.get("id"), int)),
        None,
    )
    if selected is None:
        print("lxns/collection/trophy/{id}\t0\tFAIL: 测试账号没有任何收藏条目")
    else:
        _, valid = fetch(base_url, "lxns", f"collection/trophy/{selected['id']}", token)
        passed += int(valid)

    print(f"summary={passed}/19")
    return 0 if passed == 19 else 1


if __name__ == "__main__":
    sys.exit(main())
