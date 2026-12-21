#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""飞书 interactive 卡片：构造 / 发送 / 按钮回调分发。

这个模块只依赖标准库，并且**不**在导入时依赖 feishu_bot（发送 token、pending
都是函数内延迟 import），所以：
  * qc_board/feishu_bot.py 可以安全地 import 本模块；
  * 部署包里万一没带本文件，调用方 try/except ImportError 后回退纯文本即可。

卡片结构遵循飞书消息卡片 v1（config / header / elements），按钮用
`tag=button` + `value` dict；回调由 `dispatch_action(payload)` 分发。

回调幂等：带 `tok` 的按钮（确认卡）在 `feishu_card_state.json` 里只允许
执行一次；同一个 tok 重复点击返回「已处理」toast，不会重复改预算。

对外接口（签名固定，其他模块直接 import）：
    build_status_card(data) -> dict
    build_plan_card(detail) -> dict
    build_confirm_card(desc, action) -> dict
    build_report_card(payload) -> dict
    build_alert_card(alerts) -> dict
    send_card(chat_id, card, open_id="") -> dict
    register(action, handler) -> None
    dispatch_action(payload) -> dict
    handle_callback(raw_body, headers, cfg=None) -> (int, dict)   # board.py 用
    verify_signature(timestamp, nonce, encrypt_key, raw_body, signature="") -> bool
    new_tok() -> str
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))

# 按钮 tok → {chat, kind, used}；和 feishu_pending.json 同目录，随实例走。
STATE_PATH = os.environ.get("QC_CARD_STATE") or os.path.join(
    HERE, "feishu_card_state.json")
TOKEN_TTL = 15 * 60          # 确认卡 15 分钟有效，和 PEND_TTL 对齐
STATE_MAX = 800              # 最多留 800 条，防止文件无限长
_LOCK = threading.Lock()
_HANDLERS = {}


# ---------------- 小工具 ----------------
def _txt(s, limit=None):
    """把外部字符串变成 lark_md 安全的纯文本（只转义 & < >，保留中文/emoji）。"""
    s = "" if s is None else str(s)
    if limit and len(s) > limit:
        s = s[:limit] + "…"
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _num(x, dec=0):
    """千分位数字：_num(12345.6) -> '12,346'；_num(2.314, 2) -> '2.31'。"""
    try:
        v = float(x or 0)
    except Exception:
        v = 0.0
    return ("{:,.%df}" % dec).format(v)


def _roi(x):
    """ROI 两位小数；无数据用「—」。"""
    try:
        return "%.2f" % float(x or 0)
    except Exception:
        return "—"


def _pct(x, plus=True):
    """百分比：23.4 -> '+23.4%'；None/非数 -> '—'。"""
    try:
        v = float(x)
    except Exception:
        return "—"
    return ("%+.1f%%" if plus else "%.1f%%") % v


def _div(md, fields=None):
    """一个 div 元素；fields 用于两列「表格化」字段。"""
    el = {"tag": "div", "text": {"tag": "lark_md", "content": md}}
    if fields:
        el["fields"] = fields
    return el


def _field(label, value, short=True):
    """div.fields 里的一个单元格（lark_md，label 加粗）。"""
    return {"is_short": bool(short),
            "text": {"tag": "lark_md", "content": "**%s**\n%s" % (label, value)}}


def _btn(label, act, value, typ="default"):
    """按钮：tag=button，value 必须是 dict（飞书回调原样带回）。"""
    v = dict(value or {})
    v["act"] = act
    return {"tag": "button",
            "text": {"tag": "plain_text", "content": str(label)},
            "type": typ,
            "value": v}


def _card(title, elements, template="blue", wide=True):
    """组装 config/header/elements 三件套，保证是合法 interactive 卡片。"""
    return {
        "config": {
            "wide_screen_mode": bool(wide),
            "enable_forward": True,
            "update_multi": True,
        },
        "header": {
            "template": template,
            "title": {"tag": "plain_text", "content": str(title)[:120]},
        },
        "elements": [e for e in (elements or []) if e],
    }


def _bal_text(bal):
    """余额字段兼容 dict（{value,date}）/ 数字 / None。"""
    if isinstance(bal, dict):
        v = bal.get("value")
        if v is None:
            return "—（日结未出）"
        s = _num(v)
        if bal.get("date"):
            s += "（%s结）" % _txt(bal["date"])
        return s
    if isinstance(bal, (int, float)):
        return _num(bal)
    return "—"


def _roi_color(value, target, no_data=False):
    """ROI 上色：低于目标红、达到/高于目标绿、无消耗灰。"""
    if no_data:
        return "<font color='grey'>%s</font>" % _roi(value)
    try:
        bad = target is not None and float(value or 0) < float(target)
    except Exception:
        bad = False
    color = "red" if bad else "green"
    return "<font color='%s'>%s</font>" % (color, _roi(value))


def new_tok():
    """生成一个按钮令牌（确认卡用）。调用方负责放进 pending action 并落盘。"""
    return secrets.token_hex(8)


# ---------------- 状态文件（tok 幂等） ----------------
def _load_state():
    try:
        with open(STATE_PATH, encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("tokens"), dict):
            return d
    except Exception:
        pass
    return {"tokens": {}}


def _save_state(st):
    try:
        tmp = STATE_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False)
        os.replace(tmp, STATE_PATH)
    except Exception:
        pass


def _prune(st):
    toks = st.get("tokens") or {}
    now = time.time()
    drop = [k for k, v in toks.items()
            if (v.get("used") and now - float(v.get("used_at") or v.get("at") or 0)
                > TOKEN_TTL * 4)]
    for k in drop:
        toks.pop(k, None)
    if len(toks) > STATE_MAX:
        keep = sorted(toks.items(), key=lambda kv: float(kv[1].get("at") or 0),
                      reverse=True)[:STATE_MAX]
        st["tokens"] = dict(keep)


def _put_token(tok, chat="", kind=""):
    """登记 tok：保留已使用状态，只补 chat/kind，重复调用不会复活已用令牌。"""
    if not tok:
        return
    with _LOCK:
        st = _load_state()
        rec = st["tokens"].get(tok) or {"at": time.time(), "used": False}
        if chat and not rec.get("chat"):
            rec["chat"] = str(chat)
        if kind and not rec.get("kind"):
            rec["kind"] = str(kind)
        st["tokens"][tok] = rec
        _prune(st)
        _save_state(st)


def _claim_token(tok):
    """原子占坑：返回 (ok, rec)。ok=False 表示这个 tok 已经执行过。"""
    with _LOCK:
        st = _load_state()
        rec = st["tokens"].get(tok)
        if rec and rec.get("used"):
            return False, rec
        if not rec:
            rec = {"at": time.time(), "used": False}
        rec["used"] = True
        rec["used_at"] = time.time()
        st["tokens"][tok] = rec
        _prune(st)
        _save_state(st)
        return True, rec


def _get_token(tok):
    with _LOCK:
        return dict((_load_state().get("tokens") or {}).get(tok) or {})


# ---------------- 卡片：状态 ----------------
def _bar(ratio, n=10):
    """进度条 ▓▓▓░░：ratio>1 截到 1，负数按 0。"""
    try:
        r = float(ratio)
    except Exception:
        r = 0.0
    r = max(0.0, min(1.0, r))
    k = int(round(r * n))
    return "▓" * k + "░" * (n - k)


def _delta(cur, prev, unit="%"):
    """环比小字：cur/prev → '↑18.3%'（绿）/ '↓12.0%'（红）。prev<=0 返回 ''。"""
    try:
        c = float(cur or 0)
        p0 = float(prev or 0)
    except Exception:
        return ""
    if p0 <= 0:
        return ""
    d = (c - p0) / p0 * 100.0
    up = d >= 0
    color = "green" if up else "red"
    arrow = "↑" if up else "↓"
    if abs(d) >= 500:                 # 昨日基数极小时别甩出 12035% 这种数
        return " <font color='%s'>%s&gt;500%%</font>" % (color, arrow)
    return " <font color='%s'>%s%.0f%%</font>" % (color, arrow, abs(d))


def _pace(cur, prev):
    """返回 (进度条 md, 比例) —— 今日至今 ÷ 昨日同一钟点；prev=0 返回 ('', 0)。"""
    try:
        c = float(cur or 0)
        p0 = float(prev or 0)
    except Exception:
        return "", 0.0
    if p0 <= 0:
        return "", 0.0
    ratio = c / p0
    if p0 < 50:                      # 昨日同时段基数太小，百分比没意义
        return "", ratio
    if ratio > 3:
        md = "<font color='grey'>昨日同时段进度 %s &gt;3 倍</font>" % _bar(ratio)
    else:
        md = ("<font color='grey'>昨日同时段进度 %s %.0f%%</font>"
              % (_bar(ratio), ratio * 100.0))
    return md, ratio


def build_status_card(data):
    """各户今日净成交 ROI / 消耗 / 净成交 / 余额 卡。

    data 直接传 board.get_data() 的返回值；用到的键：
        day / updated / accounts[] / total / errors[]
    accounts 每项：short, roi, net_roi, cost, gmv, bal, warn, err。
    ROI 按 net_roi（净成交，警戒线口径）与 warn 比较上色，缺 warn 时用 roi。
    """
    data = data or {}
    accounts = data.get("accounts") or []
    total = data.get("total") or {}
    day = data.get("day") or (data.get("range") or {}).get("start") \
        or time.strftime("%Y-%m-%d")
    updated = data.get("updated") or time.strftime("%H:%M:%S")
    src = "本地归档" if data.get("src") == "local" else "实时"
    today_s = time.strftime("%Y-%m-%d")
    stale = " <font color='orange'>（缓存，正在刷新）</font>" \
        if str(day)[:10] != today_s else ""
    els = [_div("**日期** %s%s　　**刷新** %s　　**来源** %s　　**账户** %d 个"
                % (_txt(day), stale, _txt(updated), src, len(accounts))),
           {"tag": "hr"}]

    if not accounts:
        els.append(_div("暂时没有账户数据：%s" % _txt(data.get("err") or "等下一轮刷新")))
    for a in accounts:
        cost = a.get("cost") or 0
        warn = a.get("warn")
        net_roi = a.get("net_roi")
        roi = a.get("roi")
        bad = False
        if warn and cost:
            bad = float(net_roi or 0) < float(warn)
        flag = ""
        if warn and cost:
            flag = " ⛔ 低于警戒线" if bad else " ✅ 达标"
        # 每个账户压成一行：只看净成交口径（用户 2026-12-08 明确要求去掉整体 ROI/成交）
        nroi = net_roi if net_roi is not None else roi
        roi_txt = "—" if not cost else _roi_color(nroi, warn, no_data=not cost)
        net_gmv = a.get("net_gmv")
        if net_gmv is None:
            net_gmv = a.get("gmv")
        prev_a = ((data.get("cmp") or {}).get("by_adv") or {}).get(str(a.get("adv") or "")) or {}
        d_cost = _delta(cost, prev_a.get("cost"))
        d_net = _delta(net_gmv, prev_a.get("net_gmv"))
        els.append(_div("**%s**%s　净ROI %s　消耗 **¥%s**%s　净成交 ¥%s%s　余额 %s"
                        % (_txt(a.get("short") or a.get("alias") or "—"),
                           flag, roi_txt, _num(cost), d_cost,
                           _num(net_gmv), d_net,
                           _bal_text(a.get("bal")))))
        pace_md, _r = _pace(cost, prev_a.get("cost"))
        if pace_md:
            els.append(_div(pace_md))
        if a.get("err"):
            els.append(_div("<font color='grey'>! %s</font>" % _txt(a["err"], 90)))

    t_cost = total.get("cost")
    if t_cost is None:
        t_cost = sum(float(a.get("cost") or 0) for a in accounts)
    t_gmv = total.get("gmv")
    if t_gmv is None:
        t_gmv = sum(float(a.get("gmv") or 0) for a in accounts)
    t_net = total.get("net_gmv")
    if t_net is None:
        t_net = sum(float(a.get("net_gmv") or 0) for a in accounts)
    t_roi = total.get("roi")
    if t_roi is None:
        t_roi = (float(t_gmv) / float(t_cost)) if float(t_cost or 0) else 0.0
    t_nroi = total.get("net_roi")
    if t_nroi is None:
        t_nroi = (float(t_net) / float(t_cost)) if float(t_cost or 0) else 0.0
    cmp_all = data.get("cmp") or {}
    t_net_orders = total.get("net_orders")
    if t_net_orders is None:
        t_net_orders = sum(int(a.get("net_orders") or 0) for a in accounts)
    els.append(_div("**合计**", fields=[
        _field("净成交 ROI", _roi(t_nroi)),
        _field("净成交金额", "¥" + _num(t_net) + _delta(t_net, cmp_all.get("net_gmv"))),
        _field("总消耗", "¥" + _num(t_cost) + _delta(t_cost, cmp_all.get("cost"))),
        _field("净成交订单", _num(t_net_orders)),
    ]))
    pace_all, ratio_all = _pace(t_cost, cmp_all.get("cost"))
    if pace_all:
        els.append(_div(pace_all))

    errs = data.get("errors") or []
    if errs:
        els.append({"tag": "hr"})
        els.append(_div("<font color='grey'>%s</font>"
                        % "；".join(_txt(x, 60) for x in errs[:3])))
    els.append({"tag": "note", "elements": [
        {"tag": "plain_text",
         "content": "口径：净成交=扣除退款后的成交；净ROI=净成交÷消耗。"
                    "数据看板与飞书同源。"}]})
    return _card("📊 今日投放 · %s" % day, els)


# ---------------- 卡片：单计划详情 ----------------
def _detail_get(detail, *keys, **kw):
    """从不同来源的 detail dict 里取第一个存在的键。"""
    for k in keys:
        if isinstance(detail, dict) and detail.get(k) is not None:
            return detail[k]
    return kw.get("default")


def build_plan_card(detail):
    """单个计划详情卡：目标 ROI / 今日 ROI / 日预算 / 消耗进度条 / 成交 / 状态。

    detail 键（兼容多种命名）：
        acct|short, ad_id, name|plan_name,
        target|roi_target|roi_goal|goal, roi|today_roi,
        budget|day_budget, cost|today_cost, gmv|today_gmv,
        status|opt|opt_status, live_ok, snapshot_at|refreshed_at
    按钮 value 固定带 act / ad_id / acct，回调侧按 act 分发。
    """
    d = detail or {}
    acct = str(_detail_get(d, "acct", "short", default="") or "")
    ad_id = str(_detail_get(d, "ad_id", "ad", default="") or "")
    name = str(_detail_get(d, "name", "plan_name", "raw", default=ad_id) or ad_id)
    target = _detail_get(d, "target", "roi_target", "roi_goal", "goal")
    roi = _detail_get(d, "roi", "today_roi", default=0)
    budget = _detail_get(d, "budget", "day_budget", default=0)
    cost = _detail_get(d, "cost", "today_cost", default=0)
    gmv = _detail_get(d, "gmv", "today_gmv", default=0)
    st = str(_detail_get(d, "status", "opt", "opt_status", default="") or "")
    live_ok = d.get("live_ok", True)
    snap = _detail_get(d, "snapshot_at", "refreshed_at", default="")

    state = {"ENABLE": "投放中", "DISABLE": "已暂停",
             "pause": "已暂停", "enable": "投放中"}.get(st, st or "—")
    template = "red" if ("暂停" in state or "DISABLE" == st) else "blue"
    try:
        costf = float(cost or 0)
        budgetf = float(budget or 0)
    except Exception:
        costf = budgetf = 0.0
    pct = (costf / budgetf) if budgetf > 0 else 0.0
    pct = max(0.0, pct)
    bar_n = 10
    k = int(round(min(pct, 1.0) * bar_n))
    bar = "█" * k + "░" * (bar_n - k)

    els = [_div("编号 **%s**　状态 **%s**" % (_txt(ad_id[-8:] or "—"), _txt(state))),
           {"tag": "hr"}]

    if target is not None and str(target) != "":
        gap = ""
        try:
            gap = "\n<font color='%s'>%+.2f</font>" % (
                "green" if float(roi or 0) >= float(target) else "red",
                float(roi or 0) - float(target))
        except Exception:
            pass
        try:
            target_s = "%.2f" % float(target)
        except Exception:
            target_s = _txt(target, 20)
        els.append(_div("", fields=[
            _field("目标 ROI", target_s),
            _field("今日 ROI", _roi_color(roi, target, no_data=costf <= 0) + gap),
            _field("日预算", "¥" + _num(budget)),
            _field("今日消耗", "¥" + _num(cost)),
        ]))
    else:
        els.append(_div("", fields=[
            _field("目标 ROI", "未设（非控成本计划）"),
            _field("今日 ROI", _roi_color(roi, None, no_data=costf <= 0)),
            _field("日预算", "¥" + _num(budget) if budgetf > 0 else "未设"),
            _field("今日消耗", "¥" + _num(cost)),
        ]))

    els.append(_div("", fields=[
        _field("今日成交", "¥" + _num(gmv)),
        _field("成交笔数", _num(_detail_get(d, "orders", "pay_orders", default=0))),
    ]))

    if budgetf > 0:
        tone = "red" if pct >= 1 else ("orange" if pct >= 0.8 else "green")
        els.append(_div("**消耗进度** [%s] <font color='%s'>%.0f%%</font>　¥%s / ¥%s"
                        % (bar, tone, pct * 100, _num(costf), _num(budgetf))))
        if pct >= 1:
            els.append(_div("<font color='red'>🚨 已撞预算线，不加上限就不起量</font>"))
        elif pct >= 0.8:
            els.append(_div("<font color='orange'>⏳ 已到 80% 以上，要不要加预算？</font>"))
    else:
        els.append(_div("日预算未设（不限 / 预算在平台侧）"))

    if not live_ok:
        els.append(_div("<font color='orange'>⚠️ 今日实时数据没拉回来，以上只有快照值</font>"))
    if snap:
        els.append(_div("<font color='grey'>快照 %s</font>" % _txt(snap, 40)))

    value = {"ad_id": ad_id, "acct": acct,
             "budget": budgetf, "target": (float(target) if target not in (None, "") else 0)}
    els.append({"tag": "action", "actions": [
        _btn("刷新", "refresh", value),
        _btn("暂停", "pause", value, "danger"),
        _btn("改预算", "budget_menu", value),
        _btn("改ROI", "roi_menu", value, "primary"),
    ]})
    els.append({"tag": "note", "elements": [
        {"tag": "plain_text", "content": "按钮回调走 /feishu/card；写操作仍先出确认卡。"}]})
    return _card("📌 %s · %s" % (acct or "计划", _txt(name, 32)), els,
                 template=template)


# ---------------- 卡片：二选（预算/ROI 档位） ----------------
def build_option_card(title, desc, options, base=None):
    """给「改预算 / 改ROI」用的档位卡：一排按钮，点一下再出确认卡。

    options: [(label, act, extra), ...]，extra 会并进按钮 value。
    base: 附在按钮 value 里的基础信息（ad_id / acct / 当前预算或 ROI）。
    """
    base = dict(base or {})
    acts = []
    for item in options or []:
        try:
            label, act, extra = item[0], item[1], (item[2] if len(item) > 2 else {})
        except Exception:
            continue
        v = dict(base)
        v.update(extra or {})
        acts.append(_btn(str(label), str(act), v,
                         "primary" if "手输" not in str(label) else "default"))
    els = [_div(str(desc or "")), {"tag": "hr"},
           {"tag": "action", "actions": acts},
           {"tag": "note", "elements": [
               {"tag": "plain_text",
                "content": "点档位后还会再出一张确认卡，点「确认执行」才真改。"}]}]
    return _card(str(title or "选择一个操作"), els, template="blue")


# ---------------- 卡片：写操作确认 ----------------
def build_confirm_card(desc, action):
    """写操作预览/确认卡：desc 多行说明 + 「确认执行 / 取消」双按钮。

    action 传即将落盘的 pending action dict，必须含 `tok`（调用方用 new_tok()
    生成）；建议再带 `chat`（chat_id），回调确认时才知道去执行哪条 pending。
    本函数会把 tok→chat 登记到 feishu_card_state.json，供 dispatch_action 查。
    """
    action = action or {}
    tok = str(action.get("tok") or new_tok())
    chat = action.get("chat") or action.get("chat_id") or ""
    _put_token(tok, chat=chat, kind=action.get("kind") or "confirm")

    text = str(desc or "").strip()
    if len(text) > 3600:
        text = text[:3600] + "\n…（说明过长已截断）"
    els = [_div(text or "（无说明）"), {"tag": "hr"}]
    els.append({"tag": "action", "actions": [
        _btn("确认执行", "confirm", {"tok": tok}, "primary"),
        _btn("取消", "cancel", {"tok": tok}, "default"),
    ]})
    els.append({"tag": "note", "elements": [
        {"tag": "plain_text",
         "content": "点「确认执行」才会真正操作；15 分钟内有效。"
                    "文字回复「确认 / 取消」同样可用。"}]})
    return _card("⚠️ 操作确认", els, template="orange")


def build_plan_list_card(acct, rows, live=None, live_ok=True, snapshot_at="",
                         warn=None):
    """计划列表卡：一行一条（状态/预算/今日消耗/今日ROI），最多 20 条。

    rows 为 board.get_data()["plans"] 的元素；live 为 {ad_id: {cost,gmv,roi}}。
    live_ok=False 表示快照没拿到，今日列显示 —；warn 为账户目标 ROI，用于染色。
    """
    rows = list(rows or [])
    live = live or {}
    elapsed = []
    total_cost = 0.0
    for a in rows:
        lv = live.get(str(a.get("id") or a.get("ad_id") or "")) or {}
        try:
            total_cost += float(lv.get("cost") or 0)
        except Exception:
            pass
    head = "**账户** %s　**计划** %d 个　**今日消耗** ¥%s" % (
        _txt(acct or "全部", 18), len(rows), _num(total_cost))
    if snapshot_at:
        head += "　**快照** %s" % _txt(snapshot_at, 20)
    if not live_ok:
        head += "\n<font color='grey'>快照未更新，今日消耗/ROI 取不到，可先回「刷新计划 %s」</font>" % _txt(acct or "", 18)
    els = [{"tag": "div", "text": {"tag": "lark_md", "content": head}},
           {"tag": "hr"}]

    for a in rows[:20]:
        aid = str(a.get("id") or a.get("ad_id") or "")
        lv = live.get(aid) or {}
        name = _txt(a.get("name") or aid or "—", 22)
        status = str(a.get("opt") or a.get("status") or "").upper()
        badge = "🟢 投放中" if status == "ENABLE" else ("⚪ 已暂停" if status == "DISABLE" else (status or "—"))
        try:
            cost = float(lv.get("cost") or 0)
        except Exception:
            cost = 0.0
        roi_html = (_roi_color(lv.get("roi"), warn, no_data=(cost <= 0))
                    if lv else "<font color='grey'>—</font>")
        els.append({"tag": "div", "text": {"tag": "lark_md", "content":
                   "**%s**　%s\n预算 ¥%s　今日 ¥%s / ROI %s" % (
                       name, badge, _num(a.get("budget")), _num(cost),
                       roi_html)}})
    if len(rows) > 20:
        els.append({"tag": "note", "elements": [{"tag": "plain_text",
                   "content": "还有 %d 条未展示，回「计划 %s」按账户筛选。" % (
                       len(rows) - 20, _txt(acct or "", 18))}]})
    els.append({"tag": "note", "elements": [{"tag": "plain_text",
               "content": "看单条详情：计划 %s <编号>；刷新数据：刷新计划 %s" % (
                   _txt(acct or "", 18), _txt(acct or "", 18))}]})
    return _card("📋 计划 · %s" % _txt(acct or "全部", 24), els, template="blue")


# ---------------- 卡片：日报 / 预警 ----------------
def _account_row(a):
    """日报里的一行账户：名字 + ROI/净ROI/消耗/成交/环比/余额/异常。"""
    if isinstance(a, str):
        return "· %s" % _txt(a, 80)
    a = a or {}
    name = _txt(a.get("short") or a.get("name") or a.get("acct") or "—", 18)
    roi = _roi(a.get("roi") if a.get("roi") is not None else a.get("net_roi"))
    nroi = _roi(a.get("net_roi")) if a.get("net_roi") is not None else None
    warn = a.get("warn")
    try:
        bad = warn is not None and float(a.get("net_roi") or a.get("roi") or 0) < float(warn)
    except Exception:
        bad = False
    color = "red" if bad else "green"
    line = "· **%s**　ROI <font color='%s'>%s</font>" % (name, color, roi)
    if nroi and nroi != roi:
        line += "（净 %s）" % nroi
    cost = "　消耗 ¥%s" % _num(a.get("cost"))
    if a.get("cost_pct") is not None:
        cost += "（%s）" % _pct(a.get("cost_pct"))
    gmv = "　成交 ¥%s" % _num(a.get("gmv"))
    if a.get("gmv_pct") is not None:
        gmv += "（%s）" % _pct(a.get("gmv_pct"))
    line += cost + gmv
    if a.get("net_roi_delta") is not None:
        line += "　净ROI %s" % _pct(a.get("net_roi_delta"))
    bal = a.get("balance")
    if bal is not None:
        label = a.get("balance_label") or "余额"
        line += "\n　%s ¥%s" % (_txt(label, 20), _num(bal))
    top = a.get("top3") or []
    if isinstance(top, dict):
        top = [top]
    if top and isinstance(top[0], dict):
        t = top[0]
        line += "\n　TOP **%s** ¥%s / ROI %s" % (
            _txt(t.get("name") or "—", 20), _num(t.get("cost")), _roi(t.get("roi")))
    if a.get("anomaly"):
        line += "\n　<font color='red'>⚠ %s</font>" % _txt(a["anomaly"], 120)
    return line


def _as_items(x):
    """把字符串 / dict / list 统一成字符串列表。"""
    if x is None:
        return []
    if isinstance(x, str):
        return [x]
    if isinstance(x, dict):
        x = x.get("items") or x.get("list") or [x]
    if not isinstance(x, (list, tuple)):
        return [str(x)]
    out = []
    for i in x:
        if isinstance(i, str):
            out.append(i)
        elif isinstance(i, dict):
            if i.get("text"):
                out.append(str(i["text"]))
            elif i.get("name") or i.get("title"):
                out.append("%s %s" % (i.get("name") or i.get("title"),
                                      i.get("msg") or i.get("detail") or ""))
            else:
                out.append(json.dumps(i, ensure_ascii=False)[:160])
        else:
            out.append(str(i))
    return out


def build_report_card(payload):
    """日报卡：标题 + 日期 + 各户行 + TOP3 + 异常。

    payload 建议键：title, day|date, updated, accounts[], total{},
    top3[](dict 或字符串), alerts[]|abnormal[], note。
    缺少任何键都能独立渲染（feishu-alerts 子代理可直接调用）。
    """
    p = payload or {}
    d = p.get("date")
    days = None
    if isinstance(d, dict):
        start, end = d.get("start") or "", d.get("end") or ""
        days = d.get("days")
        day = start if (not end or start == end) else "%s ~ %s" % (start, end)
    else:
        day = p.get("day") or d or time.strftime("%Y-%m-%d")
    kind = str(p.get("kind") or "").lower()
    fallback_title = "📊 千川周报 · %s" % day if kind == "week" else "📈 投放日报 · %s" % day
    title = p.get("title") or fallback_title
    meta = "**日期** %s" % _txt(day)
    if days:
        meta += "　**天数** %s" % _txt(days, 8)
    meta += "　**生成** %s" % _txt(p.get("updated") or time.strftime("%H:%M"))
    els = [_div(meta), {"tag": "hr"}]

    accts = p.get("accounts") or p.get("rows") or []
    if accts:
        els.append(_div("**分账户**"))
        for a in accts[:20]:
            els.append(_div(_account_row(a)))
    else:
        els.append(_div("<font color='grey'>（无分账户数据）</font>"))

    tot = p.get("total") or {}
    if tot:
        cost_s = "¥" + _num(tot.get("cost"))
        if tot.get("cost_pct") is not None:
            cost_s += "（%s）" % _pct(tot.get("cost_pct"))
        net_s = "¥" + _num(tot.get("net_gmv") or tot.get("gmv"))
        if tot.get("net_pct") is not None:
            net_s += "（%s）" % _pct(tot.get("net_pct"))
        els.append({"tag": "hr"})
        els.append(_div("", fields=[
            _field("总消耗", cost_s),
            _field("净成交", net_s),
            _field("净成交 ROI", _roi(tot.get("net_roi"))),
            _field("整体 ROI", _roi(tot.get("roi"))),
        ]))

    top3 = p.get("top3") or p.get("top") or []
    if not top3 and accts:
        # feishu-alerts 的 payload 把 top3 放在每个账户里；这里汇总成全局 TOP3
        agg = []
        for a in accts:
            if not isinstance(a, dict):
                continue
            for t in (a.get("top3") or []):
                if isinstance(t, dict):
                    agg.append(t)
        try:
            agg.sort(key=lambda t: float(t.get("cost") or 0), reverse=True)
        except Exception:
            pass
        top3 = agg[:3]
    if isinstance(top3, dict):
        top3 = [top3]
    if top3:
        els.append({"tag": "hr"})
        els.append(_div("**🏆 TOP3 计划**"))
        for i, row in enumerate(top3[:3], 1):
            if isinstance(row, dict):
                nm = _txt(row.get("name") or row.get("plan_name")
                          or row.get("short") or "—", 24)
                detail = "ROI %s　消耗 ¥%s" % (
                    _roi(row.get("roi") or row.get("net_roi")), _num(row.get("cost")))
                els.append(_div("%d. **%s**　%s" % (i, nm, detail)))
            else:
                els.append(_div("%d. %s" % (i, _txt(row, 100))))

    bad = p.get("alerts") or p.get("abnormal") or p.get("anomalies") or []
    if bad:
        els.append({"tag": "hr"})
        els.append(_div("**<font color='red'>⚠️ 异常</font>**"))
        for x in _as_items(bad)[:8]:
            els.append(_div("· " + _txt(x, 140)))
    errs = p.get("errors") or []
    if errs:
        els.append({"tag": "hr"})
        els.append(_div("**<font color='red'>取数异常</font>**"))
        for x in _as_items(errs)[:6]:
            els.append(_div("· " + _txt(x, 140)))
    if p.get("auth"):
        els.append(_div("🔑 " + _txt(p["auth"], 200)))
    if p.get("note") or p.get("footer"):
        els.append(_div("<font color='grey'>%s</font>"
                        % _txt(p.get("footer") or p.get("note"), 300)))
    els.append({"tag": "note", "elements": [
        {"tag": "plain_text", "content": "数据口径与看板一致；明细以看板为准。"}]})
    return _card(title, els, template="blue")


def _alert_section(sec, idx):
    """预警一节：兼容 {title,level,items} 与 alerts 子代理的
    {level,type,acct,ad_id,plan,text,hint,actions} 两种形状。
    """
    if isinstance(sec, str):
        return {"title": "预警", "level": "", "items": [sec], "idx": idx,
                "acct": "", "actions": []}
    sec = sec or {}
    typ = str(sec.get("type") or sec.get("kind") or "")
    acct = str(sec.get("acct") or sec.get("short") or sec.get("account") or "")
    title = sec.get("title") or sec.get("name")
    if not title:
        title = " · ".join(x for x in (typ, acct) if x) or "预警"
    items = _as_items(sec.get("items") or sec.get("alerts") or sec.get("list")
                      or sec.get("text"))
    if sec.get("plan"):
        items.append("计划：%s" % sec["plan"])
    if sec.get("ad_id"):
        items.append("计划ID：%s" % sec["ad_id"])
    if sec.get("hint"):
        items.append("建议：%s" % sec["hint"])
    acts = sec.get("actions")
    return {
        "title": str(title),
        "level": str(sec.get("level") or sec.get("severity") or ""),
        "items": items,
        "idx": idx,
        "acct": acct,
        "actions": acts if isinstance(acts, (list, tuple)) else [],
    }


def _alert_actions(sec):
    """预警条目自带的 actions（如暂停）转成按钮；未知动作交给 dispatch 兜底。"""
    out = []
    for a in (sec.get("actions") or [])[:2]:
        if not isinstance(a, dict) or not a.get("act"):
            continue
        val = {k: v for k, v in a.items() if k not in ("label", "act")}
        if sec.get("acct"):
            val.setdefault("acct", sec["acct"])
        typ = "danger" if a["act"] in ("pause", "unmount") else "default"
        out.append(_btn(a.get("label") or a["act"], a["act"], val, typ))
    return out


def _is_danger(level):
    """预警级别是否算高危（兼容 高/P0/danger/critical/red）。"""
    s = str(level or "").lower()
    return ("高" in s or "p0" in s or "danger" in s or "critical" in s
            or "red" in s)


def build_alert_card(alerts):
    """预警卡：每类一节 + 按钮；支持 list / dict / 纯字符串。

    alerts 可以是：
      * [{"level":"P1","type":"空烧","acct":"账户A","ad_id":"123",
          "plan":"计划名","text":"一行说明","hint":"...",
          "actions":[{"label":"暂停","act":"pause","ad_id":"123"}]}, ...]
      * [{"title": "ROI 偏低", "items": ["账户A ..."]}, ...]
      * ["账户A ROI 1.2 低于 1.8", ...]
      * {"alerts": [...]} / {"items": [...]}
    每节固定一个「知道了」按钮（alert_ack 只回执）；条目自带 actions
    （feishu-alerts 提供）也会渲染，写操作仍由 dispatch 的兜底提示拦回文字指令。
    """
    if isinstance(alerts, dict):
        single = any(k in alerts for k in ("type", "text", "ad_id", "plan"))
        if single and not (alerts.get("alerts") or alerts.get("items")
                           or alerts.get("list")):
            raw = [alerts]
        else:
            raw = alerts.get("alerts") or alerts.get("items") or alerts.get("list") or []
        title = alerts.get("title") or "🚨 投放预警"
        stamp = alerts.get("updated") or time.strftime("%m-%d %H:%M")
    else:
        raw, title, stamp = alerts or [], "🚨 投放预警", time.strftime("%m-%d %H:%M")
    if not isinstance(raw, (list, tuple)):
        raw = [raw]

    secs = [_alert_section(s, i) for i, s in enumerate(raw)]
    danger = any(_is_danger(s["level"]) for s in secs)
    els = [_div("**%s**　共 %d 类" % (_txt(stamp), len(secs)))]
    if not secs:
        els.append(_div("<font color='green'>✅ 当前没有需要处理的预警</font>"))
    for s in secs:
        tone = "red" if _is_danger(s["level"]) else "orange"
        lv = ("[%s] " % _txt(s["level"], 8)) if s["level"] else ""
        els.append({"tag": "hr"})
        els.append(_div("<font color='%s'>**%s%s**</font>"
                        % (tone, lv, _txt(s["title"], 60))))
        items = s["items"] or ["（无明细）"]
        for x in items[:6]:
            els.append(_div("· " + _txt(x, 140)))
        if len(items) > 6:
            els.append(_div("<font color='grey'>…还有 %d 条</font>" % (len(items) - 6)))
        acts = _alert_actions(s)
        acts.append(_btn("知道了", "alert_ack",
                         {"key": str(s["idx"]), "title": s["title"]}, "primary"))
        els.append({"tag": "action", "actions": acts})
    els.append({"tag": "note", "elements": [
        {"tag": "plain_text", "content": "点「知道了」只做回执，不会改动任何投放。"}]})
    return _card(title, els, template="red" if danger else "orange")


# ---------------- 发送 ----------------
def send_card(chat_id, card, open_id=""):
    """发送 interactive 卡片；失败重试一次（与 feishu_bot.send 同策略）。

    返回飞书原始响应 dict（成功时 code == 0）。任何异常都收成
    {"code": -1, "msg": "..."}，不向上抛。
    """
    try:
        import feishu_bot as fb
        rid, kind = (chat_id, "chat_id") if chat_id else (open_id, "open_id")
        if not rid:
            return {"code": -1, "msg": "缺少 chat_id/open_id"}
        body = {
            "receive_id": rid,
            "msg_type": "interactive",
            "content": json.dumps(card or {}, ensure_ascii=False, default=str),
        }
        url = fb.BASE + "/im/v1/messages?receive_id_type=" + kind
        r = fb._http(url, body, fb.token())
        if r.get("code") != 0:
            r2 = fb._http(url, body, fb.token())
            if r2.get("code") == 0:
                return r2
            return r if r.get("code") is not None else r2
        return r
    except Exception as e:
        return {"code": -1, "msg": str(e)[:200]}


# ---------------- 回调分发 ----------------
def register(action, handler):
    """注册按钮 action → handler。

    handler 签名：handler(value: dict) -> dict | str | None
      * value 是按钮 value（含 act；内部会额外注入 _chat/_open_id）；
      * 返回 dict：原样作为回调响应（通常 {"toast": {...}}）；
      * 返回 str：包成 success toast；
      * 返回 None：包成「已处理」success toast。
    重复注册同名 action 会覆盖旧 handler（后注册者优先）。
    """
    act = str(action or "").strip()
    if not act:
        raise ValueError("action 不能为空")
    if not callable(handler):
        raise TypeError("handler 必须可调用")
    _HANDLERS[act] = handler


def _done_card(title, lines, template="grey"):
    """点击后的「回执卡」：替换原卡片，去掉按钮，避免重复点击/误触。"""
    els = []
    for ln in lines or []:
        if ln:
            els.append(_div(str(ln)))
    return _card(title, els, template=template)


def _resp(content, typ="success", card=None):
    """飞书卡片回调响应：可选带上替换后的 card（旧版回调支持）。"""
    r = {"toast": {"type": typ, "content": content}}
    if card is not None:
        r["card"] = card
    return r


def _toast(typ, content):
    return {"toast": {"type": "success" if typ == "success" else "error",
                      "content": str(content)[:180]}}


def _extract_value(payload):
    """从新旧两种飞书卡片回调格式里挖出按钮 value dict。"""
    p = payload if isinstance(payload, dict) else {}

    def _val(x):
        return x.get("value") if isinstance(x, dict) else None

    ev = p.get("event") if isinstance(p.get("event"), dict) else {}
    for cand in (
            _val(ev.get("action")),
            _val(p.get("action")),
            p.get("value") if isinstance(p.get("value"), dict) else None,
    ):
        if isinstance(cand, dict) and cand:
            return dict(cand)
    if "act" in p or "action" in p:
        return dict(p)
    return {}


def _extract_context(payload):
    """取点击人 open_id 与会话 chat_id（群聊/单聊/新旧格式都尽量兜住）。"""
    p = payload if isinstance(payload, dict) else {}
    ev = p.get("event") if isinstance(p.get("event"), dict) else {}
    ctx = ev.get("context") if isinstance(ev.get("context"), dict) else {}
    if not ctx and isinstance(p.get("context"), dict):
        ctx = p["context"]
    op = ev.get("operator") if isinstance(ev.get("operator"), dict) else {}
    op_id = op.get("operator_id") if isinstance(op.get("operator_id"), dict) else {}
    root_op = p.get("operator") if isinstance(p.get("operator"), dict) else {}
    msg = p.get("message") if isinstance(p.get("message"), dict) else {}
    ev_msg = ev.get("message") if isinstance(ev.get("message"), dict) else {}
    open_id = (p.get("open_id") or op.get("open_id") or op_id.get("open_id")
               or root_op.get("open_id") or "")
    chat = (p.get("chat_id") or p.get("open_chat_id")
            or ctx.get("open_chat_id") or ctx.get("chat_id")
            or msg.get("chat_id") or ev_msg.get("chat_id") or "")
    return str(open_id or ""), str(chat or "")


def dispatch_action(payload):
    """按按钮 action 分发，返回飞书卡片回调响应 {"toast": {...}}。

    * 未知 action → error toast（不抛异常）；
    * 带 tok 的按钮同一 tok 只执行一次，重复点击回「已处理」；
    * handler 抛异常 → error toast，绝不把堆栈返给飞书。
    """
    try:
        value = _extract_value(payload)
        open_id, chat = _extract_context(payload)
        if open_id:
            value.setdefault("_open_id", open_id)
        if chat:
            value.setdefault("_chat", chat)
        act = str(value.get("act") or "").strip()
        if not act:
            return _toast("error", "缺少操作类型（act）")
        handler = _HANDLERS.get(act)
        if not handler:
            return _toast("error", "未知操作：%s" % act[:40])
        tok = str(value.get("tok") or "")
        if tok:
            ok, _rec = _claim_token(tok)
            if not ok:
                return _toast("success", "这条操作已经处理过了，请勿重复点击")
        try:
            res = handler(value)
        except Exception as e:
            return _toast("error", "操作失败：%s" % str(e)[:100])
        if isinstance(res, dict):
            if "toast" in res:
                return res
            if "content" in res:
                return _toast(res.get("type") or "success", res["content"])
            return {"toast": {"type": "success", "content": "已处理"},
                    **res}
        if isinstance(res, str) and res:
            return _toast("success", res)
        return _toast("success", "已处理")
    except Exception as e:
        return _toast("error", "回调处理失败：%s" % str(e)[:100])


# ---- 默认 handler：确认 / 取消 / 刷新 / 预警回执 ----
def _send_confirm_result(chat, text):
    """把 do_confirm 的执行结果发回原会话（chat 可能是 open_id）。"""
    if not text:
        return
    try:
        import feishu_bot as fb
        key = str(chat or "")
        if key.startswith("ou_"):
            fb.send("", text, key)      # 私聊兜底：pending key 是 open_id
        else:
            fb.send(key, text)
    except Exception:
        pass


def _h_confirm(value):
    """确认卡「确认执行」：按 tok 找到发起会话，后台跑 do_confirm。

    飞书要求卡片回调 3 秒内应答，而一次确认可能改多条计划/调接口；这里先回
    toast，执行结果另发一条消息，避免飞书判超时后重推。
    """
    tok = str(value.get("tok") or "")
    rec = _get_token(tok)
    chat = rec.get("chat") or ""
    if not tok or not chat:
        return _toast("error", "这条确认已过期，请重新发起操作")
    try:
        import feishu_bot as fb  # noqa: F401
    except Exception as e:
        return _toast("error", "机器人模块不可用：%s" % str(e)[:60])

    def _work():
        try:
            import feishu_bot as fb2
            msg = fb2.do_confirm(str(chat))
        except Exception as e:
            msg = "❌ 执行失败：%s" % str(e)[:120]
        _send_confirm_result(chat, msg)

    threading.Thread(target=_work, daemon=True).start()
    return _resp("已确认，正在执行", card=_done_card(
        "✅ 已确认 · 执行中",
        ["确认已收到，正在执行。", "结果会单独发一条消息给你（约 10 秒）。",
         "这张卡作废，不会再被点第二次。"], "grey"))


def _h_cancel(value):
    """确认卡「取消」：清掉该会话 pending，不执行任何写操作。"""
    tok = str(value.get("tok") or "")
    rec = _get_token(tok)
    chat = rec.get("chat") or value.get("_chat") or ""
    if not tok:
        return _toast("error", "缺少令牌，无法取消")
    try:
        import feishu_bot as fb
        if chat:
            fb.clear_pending(str(chat))
    except Exception:
        pass
    return _resp("已取消", card=_done_card(
        "已取消",
        ["没有执行任何操作，什么都保持原样。"], "grey"))


def _h_refresh(value):
    """计划卡「刷新」：后台跑「刷新计划 <账户>」，先回执避免 3 秒超时。"""
    acct = str(value.get("acct") or value.get("short") or "").strip()
    if not acct:
        return _toast("error", "缺少账户，无法刷新")
    try:
        import feishu_bot as fb

        def _work():
            try:
                fb.run_command("刷新计划 %s" % acct, "", "")
            except Exception:
                pass

        threading.Thread(target=_work, daemon=True).start()
    except Exception as e:
        return _toast("error", "机器人模块不可用：%s" % str(e)[:60])
    return _resp("已开始刷新 %s，约 1 分钟" % acct, card=_done_card(
        "🔄 已请求刷新 · %s" % acct,
        ["正在从千川拉最新数据（约 1 分钟，接口限频紧）。",
         "拉完之后再发「状态」或点刷新那个按钮外的入口看结果。"], "grey"))


def _h_alert_ack(value):
    """预警卡「知道了」：只回执，不改投放。"""
    title = str(value.get("title") or "").strip()
    return _resp("已收到%s" % (("：" + title[:40]) if title else ""), card=_done_card(
        "✅ 已回执",
        ["已记录：%s" % (title[:60] or "预警"),
         "只做回执，没有改动任何投放。"], "grey"))


def _h_write_hint(value):
    """卡片上的暂停/开启：先给当前会话发一张确认卡，不直接执行。

    改预算缺金额，仍提示走文字指令。找不到账户/会话时退回提示，绝不下写。
    """
    act = str(value.get("act") or "")
    acct = str(value.get("acct") or value.get("short") or "")
    ad = str(value.get("ad_id") or "")
    tip = {"pause": "暂停", "enable": "开启", "budget": "改预算"}.get(act, act)
    if act in ("pause", "enable") and ad and acct:
        chat = str(value.get("_chat") or "")
        open_id = str(value.get("_open_id") or "")
        # pending 的 key：群聊用 chat_id，私聊拿不到 chat_id 时退回 open_id；
        # 发送目标必须是 chat_id 类型，纯 open_id 时传空让 send_card 用 open_id。
        key = chat or open_id
        try:
            import feishu_bot as fb
            a = fb._acct(acct)
            if a and key:
                action = {"kind": "adjust", "adv": a["adv"],
                          "short": a["short"], "ad_ids": [ad],
                          "action": "pause" if act == "pause" else "enable",
                          "budget": 0}
                desc = "%s · %s %s\n\n回复「确认」执行，回复「取消」放弃。" % (
                    tip, a["short"], ad[-6:])
                reply = fb._set_confirm(key, action, desc)
                fb._send_reply(chat, reply, open_id)
                return _resp("已发确认卡，点「确认执行」才会真%s" % tip,
                             card=_done_card(
                                 "⏳ 已发出确认卡 · %s" % tip,
                                 ["%s %s（%s）" % (a["short"], ad[-6:], tip),
                                  "去下面那张「操作确认」卡点「确认执行」才会真执行。",
                                  "这张卡作废。"], "grey"))
        except Exception as e:
            return _toast("error", "生成确认卡失败：%s" % str(e)[:60])
    if act == "budget":
        txt = "改预算请发：改预算 %s <金额> %s" % (acct, ad[-6:])
        return _resp(txt, "error", _done_card("改预算 · 需要金额",
                                              [txt, "（会先出确认卡）"], "orange"))
    if act == "roi":
        txt = "改ROI请发：改ROI %s <1.9|+10%%|-0.2> %s" % (acct, ad[-6:])
        return _resp(txt, "error", _done_card("改 ROI · 需要数值",
                                              [txt, "（会先出确认卡）"], "orange"))
    return _toast("error", "请发：%s %s %s（会先出确认卡，确认后才执行）"
                  % (tip, acct, ad[-6:]))


def _h_pick(value):
    """预算/ROI 档位卡：按按钮里的 pct / 固定值算出新值，再落一张确认卡。"""
    act = str(value.get("act") or "")
    acct = str(value.get("acct") or "")
    ad = str(value.get("ad_id") or "")
    try:
        pct = float(value.get("pct") or 0)
    except Exception:
        pct = 0.0
    chat = str(value.get("_chat") or "")
    open_id = str(value.get("_open_id") or "")
    key = chat or open_id
    try:
        import feishu_bot as fb
        a = fb._acct(acct)
        if not a or not ad:
            return _toast("error", "找不到账户或计划")
        if act == "budget_pick":
            cur = float(value.get("budget") or 0)
            if cur <= 0:
                return _toast("error", "%s 没设日预算，发「改预算 %s <金额> %s」直接给绝对值"
                              % (acct, acct, ad[-6:]))
            new = max(1, int(round(cur * (1 + pct / 100.0))))
            desc = "改预算 · %s %s\n¥%s → ¥%s" % (acct, ad[-6:], int(cur), new)
            action = {"kind": "adjust", "adv": a["adv"], "short": a["short"],
                      "ad_ids": [ad], "action": "budget", "budget": new}
        elif act == "roi_pick":
            cur = float(value.get("target") or 0)
            if cur <= 0:
                return _toast("error", "%s 这条没设目标 ROI，发「改ROI %s <值> %s」直接给绝对值"
                              % (acct, acct, ad[-6:]))
            new = round(cur * (1 + pct / 100.0), 2)
            desc = "改ROI · %s %s\n%.2f → %.2f" % (acct, ad[-6:], cur, new)
            action = {"kind": "roi", "adv": a["adv"], "short": a["short"],
                      "ad_ids": [ad], "mode": "abs", "value": new}
        else:
            return _toast("error", "未知操作")
        if not key:
            return _toast("error", "拿不到会话，改从文字指令走")
        desc += "\n\n点「确认执行」才会生效。"
        reply = fb._set_confirm(key, action, desc)
        fb._send_reply(chat, reply, open_id)
        return _resp("已出确认卡，点「确认执行」才生效", card=_done_card(
            "✅ 已选档位 · %s" % ("改预算" if act == "budget_pick" else "改 ROI"),
            [desc.split("\n\n")[0].replace("\n", "　").strip(),
             "已发确认卡，去卡片里点「确认执行」才生效。",
             "这张卡作废。"], "grey"))
    except Exception as e:
        return _toast("error", "生成确认卡失败：%s" % str(e)[:60])


def _h_menu(value):
    """计划卡上的「改预算 / 改ROI」：先弹一张档位卡，不打字。"""
    act = str(value.get("act") or "")
    acct = str(value.get("acct") or "计划")
    ad = str(value.get("ad_id") or "")
    chat = str(value.get("_chat") or "")
    open_id = str(value.get("_open_id") or "")
    try:
        import feishu_bot as fb
        base = {"ad_id": ad, "acct": acct}
        if act == "budget_menu":
            cur = float(value.get("budget") or 0)
            if cur <= 0:
                return _toast("error", "这条没设日预算，发：改预算 %s <金额> %s" % (acct, ad[-6:]))
            base["budget"] = cur
            opts = [("+10%", "budget_pick", {"pct": 10}),
                    ("+20%", "budget_pick", {"pct": 20}),
                    ("+50%", "budget_pick", {"pct": 50}),
                    ("-10%", "budget_pick", {"pct": -10}),
                    ("手输", "budget_edit", {})]
            title = "改预算 · %s · %s" % (acct, ad[-6:])
            desc = "当前日预算 **¥%s**，选一档（还会出确认卡）：" % _num(cur)
        else:
            cur = float(value.get("target") or 0)
            if cur <= 0:
                return _toast("error", "这条没设目标 ROI，发：改ROI %s <值> %s" % (acct, ad[-6:]))
            base["target"] = cur
            opts = [("+5%", "roi_pick", {"pct": 5}),
                    ("+10%", "roi_pick", {"pct": 10}),
                    ("-5%", "roi_pick", {"pct": -5}),
                    ("-10%", "roi_pick", {"pct": -10}),
                    ("手输", "roi_edit", {})]
            title = "改 ROI · %s · %s" % (acct, ad[-6:])
            desc = "当前目标 ROI **%.2f**，选一档（还会出确认卡）：" % cur
        card = build_option_card(title, desc, opts, base)
        send_card(chat, card, open_id)
        return _resp("已发档位卡", card=_done_card(
            "⏳ 已发出档位卡 · %s" % ad[-6:],
            ["去下面那张「%s」卡里选一档。" % title,
             "选完还会再出确认卡，确认后才真正生效。",
             "这张卡作废。"], "grey"))
    except Exception as e:
        return _toast("error", "发档位卡失败：%s" % str(e)[:60])


def _h_edit(value):
    """「手输」按钮：给文字命令模板（不写入）。"""
    act = str(value.get("act") or "")
    acct = str(value.get("acct") or "")
    ad = str(value.get("ad_id") or "")
    if act == "budget_edit":
        return _toast("error", "改预算请发：改预算 %s <金额> %s" % (acct, ad[-6:]))
    return _toast("error", "改ROI请发：改ROI %s <1.9|+10%|-0.2> %s" % (acct, ad[-6:]))


register("confirm", _h_confirm)
register("cancel", _h_cancel)
register("refresh", _h_refresh)
register("alert_ack", _h_alert_ack)
for _a in ("budget_pick", "roi_pick"):
    register(_a, _h_pick)
for _a in ("budget_menu", "roi_menu"):
    register(_a, _h_menu)
for _a in ("budget_edit", "roi_edit"):
    register(_a, _h_edit)
for _a in ("pause", "enable", "budget", "roi"):
    register(_a, _h_write_hint)


# ---------------- HTTP 回调入口（board.py 调） ----------------
def sign(timestamp, nonce, encrypt_key, raw_body):
    """算飞书回调签名：sha256(timestamp + nonce + encrypt_key + raw_body)。"""
    body = raw_body.decode("utf-8", "ignore") if isinstance(raw_body, bytes) \
        else str(raw_body or "")
    return hashlib.sha256((str(timestamp) + str(nonce) + str(encrypt_key) + body)
                          .encode("utf-8")).hexdigest()


def verify_signature(timestamp, nonce, encrypt_key, raw_body, signature=""):
    """校验飞书 X-Lark-Signature：sha256(timestamp + nonce + encrypt_key + body)。

    encrypt_key 为空 → 不启用校验，直接 True（本地/未配置加密时）。
    body 可以是 bytes 或 str，按 UTF-8 处理；缺 timestamp/nonce/签名视为失败。
    """
    if not encrypt_key:
        return True
    if not timestamp or not nonce or not signature:
        return False
    want = sign(timestamp, nonce, encrypt_key, raw_body)
    return hmac.compare_digest(want, str(signature))


def _check_signature(headers, raw_body, encrypt_key):
    """内部：从 header 取时间戳/nonce/签名并比对。返回 (ok, reason)。"""
    ts = _header(headers, "X-Lark-Request-Timestamp")
    nonce = _header(headers, "X-Lark-Request-Nonce")
    sig = _header(headers, "X-Lark-Signature")
    if not encrypt_key:
        return True, ""
    if not ts or not nonce or not sig:
        return False, "missing signature headers"
    body = raw_body.decode("utf-8", "ignore") if isinstance(raw_body, bytes) \
        else str(raw_body or "")
    want = hashlib.sha256((ts + nonce + str(encrypt_key) + body)
                          .encode("utf-8")).hexdigest()
    return hmac.compare_digest(want, sig), "signature mismatch"


def _header(headers, name):
    """大小写不敏感地取 header；兼容 email.message.Message / dict / None。"""
    if headers is None:
        return ""
    try:
        v = headers.get(name)
        if v:
            return str(v)
    except Exception:
        pass
    try:
        low = name.lower()
        for k, v in headers.items():
            if str(k).lower() == low and v:
                return str(v)
    except Exception:
        pass
    return ""


def _cfg():
    """读飞书配置；读不到（本地/测试）返回 {}，绝不抛。"""
    try:
        import feishu_bot as fb
        return fb.cfg() or {}
    except Exception:
        return {}


def handle_callback(raw_body, headers, cfg=None):
    """POST /feishu/card 的完整处理：解密 → 验签 → challenge → dispatch。

    返回 (http_status, dict)，status 固定 200（连验签失败也只回 toast，
    避免飞书反复重推）；异常路径同样 200，不把堆栈返给飞书。
    """
    try:
        c = cfg if isinstance(cfg, dict) else _cfg()
        key = str(c.get("encrypt_key") or "").strip()
        ok, why = _check_signature(headers, raw_body, key)
        if not ok:
            out = _toast("error", "签名校验失败")
            out["code"] = 403
            out["msg"] = why
            return 200, out
        try:
            body = json.loads((raw_body or b"{}").decode("utf-8") or "{}")
        except Exception:
            return 200, _toast("error", "请求体不是合法 JSON")
        if not isinstance(body, dict):
            return 200, _toast("error", "请求体格式不正确")

        # 加密回调（配置了 encrypt_key 时飞书可能整体加密）
        if "encrypt" in body:
            if not key:
                return 200, _toast("error", "收到加密回调但未配置 encrypt_key")
            try:
                import feishu_bot as fb
                body = fb._decrypt(key, body["encrypt"])
            except Exception as e:
                return 200, _toast("error", "解密失败：%s" % str(e)[:60])
            if not isinstance(body, dict):
                return 200, _toast("error", "解密后格式不正确")

        # 配置回调地址时的 challenge（新旧字段都认）
        if body.get("type") == "url_verification" or "challenge" in body:
            return 200, {"challenge": body.get("challenge")}
        return 200, dispatch_action(body)
    except Exception as e:
        return 200, _toast("error", "卡片回调处理失败：%s" % str(e)[:100])


# ---------------- 本地自测 ----------------
if __name__ == "__main__":
    demo = build_status_card({
        "day": "2026-12-08", "updated": "17:20:01",
        "accounts": [
            {"short": "账户B", "roi": 2.31, "net_roi": 2.05, "cost": 3820.5,
             "gmv": 8835, "warn": 1.8, "bal": {"value": 12600, "date": "12-07"}},
            {"short": "账户E", "roi": 1.42, "net_roi": 1.20, "cost": 1560.8,
             "gmv": 2216, "warn": 1.8, "bal": None},
        ],
        "total": {"cost": 5381.3, "gmv": 11051, "net_gmv": 9000,
                  "roi": 2.05, "net_roi": 1.67},
    })
    print(json.dumps(demo, ensure_ascii=False, indent=2)[:3000])
    conf = build_confirm_card("暂停 账户B\n· 300001 12-02_达人甲_v1",
                              {"tok": "demo123", "chat": "demo"})
    print(json.dumps(conf, ensure_ascii=False, indent=2)[:2000])
