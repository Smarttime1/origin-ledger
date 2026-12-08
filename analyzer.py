"""محرّك مراجعة دفاعي محلي من SMART TIME."""

from __future__ import annotations

import ipaddress

import json

import re

from urllib.parse import urlsplit

_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+\Z", re.ASCII)

_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

def _json(text):
    def distinct(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("JSON فيه مفاتيح مكررة.")
            result[key] = value
        return result
    try:
        result = json.loads(text, object_pairs_hook=distinct)
    except (json.JSONDecodeError, RecursionError):
        raise ValueError("JSON غير صالح.") from None
    if not isinstance(result, dict):
        raise ValueError("المطلوب كائن JSON.")
    return result

def _parse(text):
    """Read a single response as saved text, or headers in a JSON envelope."""
    headers = {}
    context = {}

    def add(name, value):
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
            raise ValueError("اسم ترويسة HTTP غير صالح.")
        if not isinstance(value, str) or _CTRL.search(value):
            raise ValueError("قيمة ترويسة HTTP غير صالحة.")
        headers.setdefault(name.lower(), []).append(value.strip(" \t"))

    if text.lstrip().startswith(("{", "[")):
        obj = _json(text)
        raw = obj.get("headers", obj)
        if "headers" in obj:
            context = {key: val for key, val in obj.items() if key != "headers"}
        if not isinstance(raw, dict):
            raise ValueError("الحقل headers لازم يكون كائن JSON.")
        for name, values in raw.items():
            if not isinstance(values, list):
                values = [values]
            for value in values:
                add(name, value)
        return headers, context

    lines = text.lstrip("\r\n").split("\n")
    if lines and re.fullmatch(r"HTTP/\d+(?:\.\d+)?[ \t]+[1-5]\d\d(?:[ \t]+[^\r\n]*)?\r?", lines[0]):
        lines = lines[1:]
    for line in lines:
        if line.endswith("\r"):
            line = line[:-1]
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep:
            raise ValueError("كل سطر لازم يكون ترويسة بصيغة Name: value.")
        add(name, value)
    if not headers and not text.strip():
        raise ValueError("المدخل فارغ؛ استخدم {} لعينة بلا ترويسات.")
    return headers, context

def _add(out, severity, message, fix=None):
    finding = {"severity": severity, "message": message}
    if fix:
        finding["fix"] = fix
    out.append(finding)

def _result(title, out, **details):
    return {"summary": f"{title}: {len(out)} ملاحظة في العينة.", "findings": out, "details": details}

def _web_origin(value):
    if not isinstance(value, str) or not value or any(c.isspace() for c in value) or _CTRL.search(value) or "\\" in value:
        raise ValueError("المصدر يجب أن يكون HTTP(S) بصيغة scheme://host[:port].")
    try:
        u = urlsplit(value)
        port = u.port
        host = u.hostname
    except ValueError:
        raise ValueError("المصدر غير صالح.") from None
    if u.scheme not in ("http", "https") or not host or u.username is not None or u.password is not None or u.path not in ("", "/") or "?" in value or "#" in value:
        raise ValueError("المصدر يجب أن يكون HTTP(S) ومن دون مسار أو اعتماد.")
    if ":" in host:
        try:
            host = ipaddress.IPv6Address(host).compressed
        except ValueError:
            raise ValueError("عنوان IPv6 غير صالح.") from None
    else:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError("اسم المضيف غير صالح.") from None
        if not host or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.removesuffix(".").split(".")):
            raise ValueError("اسم المضيف غير صالح.")
    return (u.scheme, host, port if port is not None else (443 if u.scheme == "https" else 80))

def _allowed(obj):
    values = obj.get("allowed_origins", [])
    if not isinstance(values, list):
        raise ValueError("الحقل allowed_origins لازم يكون قائمة مصادر HTTP(S).")
    return {_web_origin(x) for x in values}

def _cors(headers, context):
    findings = []
    origins = headers.get("access-control-allow-origin", [])
    credentials = headers.get("access-control-allow-credentials", [])
    allowed = _allowed(context)
    cred = credentials == ["true"]
    if credentials and not cred:
        _add(findings, "low", "ترويسة الاعتمادات ليست بالقيمة الوحيدة الصالحة true.",
             "احذف الترويسة إذا لم تحتج الاعتمادات، أو استخدم true مرة واحدة.")
    if not origins:
        if credentials:
            _add(findings, "info", "ترويسة الاعتمادات موجودة، لكن لا يوجد مصدر مسموح في هذه العينة.")
        return _result("سياسة CORS", findings, allow_origin="absent", credentials_header=cred)
    if len(origins) != 1:
        _add(findings, "medium", "ترويسة المصدر مكررة، ما قد يجعل المتصفح يرفض مشاركة الرد.")
        return _result("سياسة CORS", findings, allow_origin="duplicate", credentials_header=cred)
    source = origins[0]
    mode = "specific"
    if source == "*":
        mode = "wildcard"
        if cred:
            _add(findings, "medium", "المتصفح لا يقبل wildcard مع طلب يعتمد على الاعتمادات.",
                 "حدّد مصدراً موثوقاً صراحةً إذا كانت مشاركة الرد مع الاعتمادات مقصودة.")
        else:
            _add(findings, "info", "أي موقع يستطيع قراءة الردود بدون اعتمادات وفق هذه السياسة.",
                 "تأكد أن هذا مقصود لبيانات عامة.")
    elif source == "null":
        mode = "null"
        _add(findings, "medium", "تسمح السياسة بالمصدر null، الذي قد يمثل سياقات متعددة.",
             "استخدم مصادر موثوقة محددة بدل null إن أمكن.")
    else:
        try:
            src = _web_origin(source)
            if "allowed_origins" in context and src not in allowed:
                _add(findings, "high" if cred else "medium", "المصدر المسموح ليس في قائمة الثقة المقدمة.",
                     "قارن المصدر مع قائمة موثوقة ثابتة من التطبيق.")
        except ValueError:
            mode = "invalid"
            _add(findings, "medium", "قيمة المصدر لا تمثل مصدراً واحداً صالحاً لمتصفح الويب.")
        vary = {item.strip().lower() for v in headers.get("vary", []) for item in v.split(",")}
        if mode == "specific" and not ({"origin", "*"} & vary):
            _add(findings, "info", "إذا كان المصدر يتغير حسب الطلب، فلا تظهر Vary: Origin في العينة.",
                 "أضف Vary: Origin عندما يتغيّر الرد باختلاف Origin.")
    return _result("سياسة CORS", findings, allow_origin=mode, credentials_header=cred)

def audit(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 1_000_000:
        raise ValueError("أدخل عينة نصية لا تتجاوز مليون محرف.")
    return _cors(*_parse(text))
