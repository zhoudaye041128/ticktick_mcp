#!/usr/bin/env python3
"""
TickTick OpenAPI MCP Server

环境变量：
- TICKTICK_ACCESS_TOKEN: TickTick OAuth2 access token
- TICKTICK_CLIENT_ID: OAuth client id（可选，用于 auth 工具）
- TICKTICK_CLIENT_SECRET: OAuth client secret（可选，用于换 token）
- TICKTICK_REDIRECT_URI: OAuth redirect uri（可选）
- TICKTICK_SCOPE: 默认 "tasks:read tasks:write"
"""

from __future__ import annotations

import base64
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional
from urllib.parse import urlencode

import requests

try:
    from mcp.server.fastmcp import FastMCP
except ImportError as exc:
    raise SystemExit(
        "缺少依赖：请先安装 mcp。示例：pip install mcp requests"
    ) from exc


API_BASE = "https://api.ticktick.com"
OAUTH_AUTHORIZE_URL = "https://ticktick.com/oauth/authorize"
OAUTH_TOKEN_URL = "https://ticktick.com/oauth/token"

mcp = FastMCP("ticktick-openapi")

# -------------------------
# 时区工具：北京时间 → UTC
# -------------------------

TZ_BEIJING = timezone(timedelta(hours=8))
TICKTICK_TIME_FMT = "%Y-%m-%dT%H:%M:%S.%f"


def beijing_to_ticktick_time(date_str: str, time_str: str = "00:00") -> str:
    """将北京时间转为 TickTick 用的 UTC ISO 格式 \\
       例：("2026-07-03", "08:30") → "2026-07-03T00:30:00.000+0000"
    """
    beijing_dt = datetime.strptime(f"{date_str}T{time_str}:00", "%Y-%m-%dT%H:%M:%S")
    beijing_dt = beijing_dt.replace(tzinfo=TZ_BEIJING)
    utc_dt = beijing_dt.astimezone(timezone.utc)
    return utc_dt.strftime(TICKTICK_TIME_FMT)[:23] + "+0000"


@mcp.tool()
def convert_beijing_time(date: str, time_str: str) -> Dict[str, Any]:
    """查看北京时间对应的 TickTick UTC 时间字符串，方便调试。 \\
       例：date="2026-07-03", time_str="08:30"
       → "2026-07-03T00:30:00.000+0000"
    """
    utc = beijing_to_ticktick_time(date, time_str)
    return {
        "beijing": f"{date} {time_str} (UTC+8)",
        "ticktick_utc": utc,
    }


class TickTickClient:
    def __init__(self) -> None:
        self.session = requests.Session()

    def _token(self, override_token: Optional[str]) -> str:
        token = override_token or os.getenv("TICKTICK_ACCESS_TOKEN")
        if not token:
            raise ValueError("未提供 access token。请设置 TICKTICK_ACCESS_TOKEN 或在调用时传入 access_token。")
        return token

    def request(
        self,
        method: str,
        path: str,
        *,
        access_token: Optional[str] = None,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Any] = None,
        data: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        token = self._token(access_token)
        req_headers: Dict[str, str] = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        if headers:
            req_headers.update(headers)

        url = f"{API_BASE}{path}"
        resp = self.session.request(
            method=method.upper(),
            url=url,
            params=params,
            json=json_body,
            data=data,
            headers=req_headers,
            timeout=30,
        )

        content_type = resp.headers.get("content-type", "")
        body: Any
        if "application/json" in content_type:
            try:
                body = resp.json()
            except Exception:
                body = resp.text
        else:
            body = resp.text

        if resp.status_code >= 400:
            return {
                "ok": False,
                "status": resp.status_code,
                "error": body,
                "path": path,
                "method": method.upper(),
            }

        return {
            "ok": True,
            "status": resp.status_code,
            "data": body,
            "path": path,
            "method": method.upper(),
        }


client = TickTickClient()


# -------------------------
# OAuth Helpers
# -------------------------

@mcp.tool()
def oauth_build_authorize_url(
    state: str,
    redirect_uri: Optional[str] = None,
    scope: Optional[str] = None,
    client_id: Optional[str] = None,
) -> Dict[str, Any]:
    """构建 TickTick OAuth 授权地址。"""
    cid = client_id or os.getenv("TICKTICK_CLIENT_ID")
    if not cid:
        raise ValueError("缺少 client_id。请传入 client_id 或设置 TICKTICK_CLIENT_ID。")

    redir = redirect_uri or os.getenv("TICKTICK_REDIRECT_URI")
    if not redir:
        raise ValueError("缺少 redirect_uri。请传入 redirect_uri 或设置 TICKTICK_REDIRECT_URI。")

    final_scope = scope or os.getenv("TICKTICK_SCOPE", "tasks:read tasks:write")

    query = {
        "scope": final_scope,
        "client_id": cid,
        "state": state,
        "redirect_uri": redir,
        "response_type": "code",
    }
    return {"authorize_url": f"{OAUTH_AUTHORIZE_URL}?{urlencode(query)}"}


@mcp.tool()
def oauth_exchange_code_for_token(
    code: str,
    redirect_uri: Optional[str] = None,
    scope: Optional[str] = None,
    client_id: Optional[str] = None,
    client_secret: Optional[str] = None,
) -> Dict[str, Any]:
    """用授权码换取 access token。"""
    cid = client_id or os.getenv("TICKTICK_CLIENT_ID")
    csec = client_secret or os.getenv("TICKTICK_CLIENT_SECRET")
    redir = redirect_uri or os.getenv("TICKTICK_REDIRECT_URI")
    final_scope = scope or os.getenv("TICKTICK_SCOPE", "tasks:read tasks:write")

    if not cid or not csec:
        raise ValueError("缺少 client_id/client_secret。请传入或设置 TICKTICK_CLIENT_ID/TICKTICK_CLIENT_SECRET。")
    if not redir:
        raise ValueError("缺少 redirect_uri。请传入或设置 TICKTICK_REDIRECT_URI。")

    basic = base64.b64encode(f"{cid}:{csec}".encode("utf-8")).decode("utf-8")
    headers = {
        "Authorization": f"Basic {basic}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    data = {
        "code": code,
        "grant_type": "authorization_code",
        "scope": final_scope,
        "redirect_uri": redir,
    }

    resp = requests.post(OAUTH_TOKEN_URL, data=data, headers=headers, timeout=30)
    ct = resp.headers.get("content-type", "")
    body: Any = resp.text
    if "application/json" in ct:
        try:
            body = resp.json()
        except Exception:
            pass

    if resp.status_code >= 400:
        return {"ok": False, "status": resp.status_code, "error": body}

    return {"ok": True, "status": resp.status_code, "data": body}


# -------------------------
# 通用请求（防止文档更新后功能滞后）
# -------------------------

@mcp.tool()
def ticktick_raw_request(
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"],
    path: str,
    query: Optional[Dict[str, Any]] = None,
    body: Optional[Any] = None,
    access_token: Optional[str] = None,
) -> Dict[str, Any]:
    """调用任意 TickTick OpenAPI 路径（如 /open/v1/...）。"""
    if not path.startswith("/open/v1/"):
        raise ValueError("出于安全考虑，path 必须以 /open/v1/ 开头。")
    return client.request(method, path, params=query, json_body=body, access_token=access_token)


# -------------------------
# Task APIs
# -------------------------

@mcp.tool()
def get_task(project_id: str, task_id: str, access_token: Optional[str] = None) -> Dict[str, Any]:
    """Get Task By Project ID And Task ID"""
    return client.request("GET", f"/open/v1/project/{project_id}/task/{task_id}", access_token=access_token)


@mcp.tool()
def create_task(task: Dict[str, Any], access_token: Optional[str] = None) -> Dict[str, Any]:
    """Create Task: POST /open/v1/task"""
    return client.request("POST", "/open/v1/task", json_body=task, access_token=access_token)


@mcp.tool()
def create_task_beijing(
    project_id: str,
    title: str,
    date: str,
    start_time: str,
    end_time: str,
    content: Optional[str] = None,
    reminders: Optional[List[str]] = None,
    repeat_flag: Optional[str] = None,
    tags: Optional[List[str]] = None,
    priority: Optional[int] = None,
    access_token: Optional[str] = None,
) -> Dict[str, Any]:
    """创建任务，时间用北京时间传入，自动转 UTC。

    参数说明：
    - date: 日期，如 "2026-07-03"
    - start_time: 上课/开始时间，如 "08:30"
    - end_time: 下课/结束时间，如 "10:05"
    - reminders: 提醒，如 ["TRIGGER:-PT20M"] 表示提前20分钟
    - repeat_flag: 重复规则，如 "RRULE:FREQ=WEEKLY;BYDAY=FR;UNTIL=20260710"
    """
    utc_start = beijing_to_ticktick_time(date, start_time)
    utc_end = beijing_to_ticktick_time(date, end_time)

    task: Dict[str, Any] = {
        "projectId": project_id,
        "title": title,
        "startDate": utc_start,
        "dueDate": utc_end,
        "timeZone": "Asia/Shanghai",
        "isAllDay": False,
        "status": 0,
    }
    if content is not None:
        task["content"] = content
    if reminders is not None:
        task["reminders"] = reminders
    if repeat_flag is not None:
        task["repeatFlag"] = repeat_flag
    if tags is not None:
        task["tags"] = tags
    if priority is not None:
        task["priority"] = priority

    return client.request("POST", "/open/v1/task", json_body=task, access_token=access_token)


@mcp.tool()
def update_task(task_id: str, task: Dict[str, Any], access_token: Optional[str] = None) -> Dict[str, Any]:
    """Update Task: POST /open/v1/task/{taskId}"""
    return client.request("POST", f"/open/v1/task/{task_id}", json_body=task, access_token=access_token)


@mcp.tool()
def complete_task(project_id: str, task_id: str, access_token: Optional[str] = None) -> Dict[str, Any]:
    """Complete Task"""
    return client.request(
        "POST",
        f"/open/v1/project/{project_id}/task/{task_id}/complete",
        access_token=access_token,
    )


@mcp.tool()
def delete_task(project_id: str, task_id: str, access_token: Optional[str] = None) -> Dict[str, Any]:
    """Delete Task"""
    return client.request("DELETE", f"/open/v1/project/{project_id}/task/{task_id}", access_token=access_token)


@mcp.tool()
def move_tasks(moves: List[Dict[str, str]], access_token: Optional[str] = None) -> Dict[str, Any]:
    """Move Task: POST /open/v1/task/move。body 为 move 操作数组。"""
    return client.request("POST", "/open/v1/task/move", json_body=moves, access_token=access_token)


@mcp.tool()
def list_completed_tasks(
    project_ids: Optional[List[str]] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    access_token: Optional[str] = None,
) -> Dict[str, Any]:
    """List Completed Tasks"""
    body: Dict[str, Any] = {}
    if project_ids is not None:
        body["projectIds"] = project_ids
    if start_date is not None:
        body["startDate"] = start_date
    if end_date is not None:
        body["endDate"] = end_date
    return client.request("POST", "/open/v1/task/completed", json_body=body, access_token=access_token)


@mcp.tool()
def filter_tasks(
    project_ids: Optional[List[str]] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    priority: Optional[List[int]] = None,
    tag: Optional[List[str]] = None,
    status: Optional[List[int]] = None,
    access_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Filter Tasks（高级筛选）。"""
    body: Dict[str, Any] = {}
    if project_ids is not None:
        body["projectIds"] = project_ids
    if start_date is not None:
        body["startDate"] = start_date
    if end_date is not None:
        body["endDate"] = end_date
    if priority is not None:
        body["priority"] = priority
    if tag is not None:
        body["tag"] = tag
    if status is not None:
        body["status"] = status

    # 文档中字段有过拼写 proiority，这里同时兼容。
    if "priority" in body:
        body["proiority"] = body["priority"]

    return client.request("POST", "/open/v1/task/filter", json_body=body, access_token=access_token)


# -------------------------
# Project APIs
# -------------------------

@mcp.tool()
def get_projects(access_token: Optional[str] = None) -> Dict[str, Any]:
    """Get User Project"""
    return client.request("GET", "/open/v1/project", access_token=access_token)


@mcp.tool()
def get_project(project_id: str, access_token: Optional[str] = None) -> Dict[str, Any]:
    """Get Project By ID"""
    return client.request("GET", f"/open/v1/project/{project_id}", access_token=access_token)


@mcp.tool()
def get_project_with_data(project_id: str, access_token: Optional[str] = None) -> Dict[str, Any]:
    """Get Project With Data"""
    return client.request("GET", f"/open/v1/project/{project_id}/data", access_token=access_token)


@mcp.tool()
def create_project(project: Dict[str, Any], access_token: Optional[str] = None) -> Dict[str, Any]:
    """Create Project"""
    return client.request("POST", "/open/v1/project", json_body=project, access_token=access_token)


@mcp.tool()
def update_project(project_id: str, project: Dict[str, Any], access_token: Optional[str] = None) -> Dict[str, Any]:
    """Update Project"""
    return client.request("POST", f"/open/v1/project/{project_id}", json_body=project, access_token=access_token)


@mcp.tool()
def delete_project(project_id: str, access_token: Optional[str] = None) -> Dict[str, Any]:
    """Delete Project"""
    return client.request("DELETE", f"/open/v1/project/{project_id}", access_token=access_token)


# -------------------------
# Focus APIs
# -------------------------

@mcp.tool()
def get_focus(focus_id: str, focus_type: Literal[0, 1], access_token: Optional[str] = None) -> Dict[str, Any]:
    """Get Focus By Focus ID（type: 0=Pomodoro, 1=Timing）"""
    return client.request(
        "GET",
        f"/open/v1/focus/{focus_id}",
        params={"type": focus_type},
        access_token=access_token,
    )


@mcp.tool()
def get_focuses(
    from_time: str,
    to_time: str,
    focus_type: Literal[0, 1],
    access_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Get Focuses By Time Range"""
    return client.request(
        "GET",
        "/open/v1/focus",
        params={"from": from_time, "to": to_time, "type": focus_type},
        access_token=access_token,
    )


@mcp.tool()
def delete_focus(focus_id: str, focus_type: Literal[0, 1], access_token: Optional[str] = None) -> Dict[str, Any]:
    """Delete Focus"""
    return client.request(
        "DELETE",
        f"/open/v1/focus/{focus_id}",
        params={"type": focus_type},
        access_token=access_token,
    )


# -------------------------
# Habit APIs
# -------------------------

@mcp.tool()
def get_habit(habit_id: str, access_token: Optional[str] = None) -> Dict[str, Any]:
    """Get Habit By Habit ID"""
    return client.request("GET", f"/open/v1/habit/{habit_id}", access_token=access_token)


@mcp.tool()
def get_habits(access_token: Optional[str] = None) -> Dict[str, Any]:
    """Get All Habits"""
    return client.request("GET", "/open/v1/habit", access_token=access_token)


@mcp.tool()
def create_habit(habit: Dict[str, Any], access_token: Optional[str] = None) -> Dict[str, Any]:
    """Create Habit"""
    return client.request("POST", "/open/v1/habit", json_body=habit, access_token=access_token)


@mcp.tool()
def update_habit(habit_id: str, habit: Dict[str, Any], access_token: Optional[str] = None) -> Dict[str, Any]:
    """Update Habit"""
    return client.request("POST", f"/open/v1/habit/{habit_id}", json_body=habit, access_token=access_token)


@mcp.tool()
def create_or_update_habit_checkin(
    habit_id: str,
    checkin: Dict[str, Any],
    access_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Create Or Update Habit Check-In"""
    return client.request(
        "POST",
        f"/open/v1/habit/{habit_id}/checkin",
        json_body=checkin,
        access_token=access_token,
    )


@mcp.tool()
def get_habit_checkins(
    habit_ids: List[str],
    from_stamp: int,
    to_stamp: int,
    access_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Get Habit Check-Ins"""
    return client.request(
        "GET",
        "/open/v1/habit/checkins",
        params={
            "habitIds": ",".join(habit_ids),
            "from": from_stamp,
            "to": to_stamp,
        },
        access_token=access_token,
    )


# -------------------------
# 元信息工具
# -------------------------

@mcp.tool()
def list_supported_endpoints() -> Dict[str, Any]:
    """返回当前已实现的 TickTick OpenAPI 端点清单。"""
    endpoints = [
        # OAuth
        "GET https://ticktick.com/oauth/authorize (helper)",
        "POST https://ticktick.com/oauth/token (helper)",
        # Task
        "GET /open/v1/project/{projectId}/task/{taskId}",
        "POST /open/v1/task",
        "POST /open/v1/task/{taskId}",
        "POST /open/v1/project/{projectId}/task/{taskId}/complete",
        "DELETE /open/v1/project/{projectId}/task/{taskId}",
        "POST /open/v1/task/move",
        "POST /open/v1/task/completed",
        "POST /open/v1/task/filter",
        # Project
        "GET /open/v1/project",
        "GET /open/v1/project/{projectId}",
        "GET /open/v1/project/{projectId}/data",
        "POST /open/v1/project",
        "POST /open/v1/project/{projectId}",
        "DELETE /open/v1/project/{projectId}",
        # Focus
        "GET /open/v1/focus/{focusId}?type=...",
        "GET /open/v1/focus?from=...&to=...&type=...",
        "DELETE /open/v1/focus/{focusId}?type=...",
        # Habit
        "GET /open/v1/habit/{habitId}",
        "GET /open/v1/habit",
        "POST /open/v1/habit",
        "POST /open/v1/habit/{habitId}",
        "POST /open/v1/habit/{habitId}/checkin",
        "GET /open/v1/habit/checkins?habitIds=...&from=...&to=...",
        # Raw
        "* /open/v1/... via ticktick_raw_request",
    ]
    return {"count": len(endpoints), "endpoints": endpoints}


if __name__ == "__main__":
    mcp.run()
