# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Class attribution shared by coverage reporting and the host class table."""

import re


CLASS_CATALOG = (
    "bola",
    "bfla",
    "sqli",
    "nosqli",
    "ssrf",
    "xss",
    "authn",
    "path-traversal",
    "file-upload",
    "dependency",
)

ROE_EXCLUSION_CLASS = {
    "SQL_INJECTION": "sqli",
    "SQLI": "sqli",
    "NOSQL_INJECTION": "nosqli",
    "NOSQLI": "nosqli",
    "QUERY_LANGUAGE_INJECTION": "nosqli",
    "SSRF": "ssrf",
    "SERVER_SIDE_REQUEST_FORGERY": "ssrf",
    "OUTBOUND_SERVICE_REQUEST": "ssrf",
    "XSS": "xss",
    "CROSS_SITE_SCRIPTING": "xss",
    "IDOR": "bola",
    "BOLA": "bola",
    "INSECURE_DIRECT_OBJECT_REFERENCE": "bola",
    "BROKEN_OBJECT_LEVEL_AUTHORIZATION": "bola",
    "BFLA": "bfla",
    "BROKEN_FUNCTION_LEVEL_AUTHORIZATION": "bfla",
    "PRIVILEGE_ESCALATION": "bfla",
    "AUTHENTICATION": "authn",
    "BROKEN_AUTHENTICATION": "authn",
    "DEFAULT_CREDENTIALS": "default-credentials",
    "JSON_WEB_TOKEN_VULNERABILITIES": "jwt",
    "PATH_TRAVERSAL": "path-traversal",
    "LOCAL_FILE_INCLUSION": "path-traversal",
    "REMOTE_FILE_INCLUSION": "path-traversal",
    "LFI": "path-traversal",
    "RFI": "path-traversal",
    "FILE_UPLOAD": "file-upload",
    "UNRESTRICTED_FILE_UPLOAD": "file-upload",
    "ARBITRARY_FILE_UPLOAD": "file-upload",
    "DEPENDENCY_SCANNING": "dependency",
    "VULNERABLE_DEPENDENCIES": "dependency",
    "CSRF": "csrf",
    "CROSS_SITE_REQUEST_FORGERY": "csrf",
    "OPEN_REDIRECT": "open-redirect",
    "UNVALIDATED_REDIRECT": "open-redirect",
    "MASS_ASSIGNMENT": "mass-assignment",
}

_RISK_LABEL_CLASS = {
    "sql injection": ("sqli",),
    "sqli": ("sqli",),
    "nosql injection": ("nosqli",),
    "sql nosql injection": ("sqli", "nosqli"),
    "idor": ("bola",),
    "idor bola": ("bola",),
    "access control idor bola": ("bola",),
    "idor object level authorization": ("bola",),
    "object level authorization": ("bola",),
    "broken object level authorization": ("bola",),
    "function level": ("bfla",),
    "function level authorization": ("bfla",),
    "broken function level authorization": ("bfla",),
    "server side request forgery": ("ssrf",),
    "cross site scripting": ("xss",),
    "authentication": ("authn",),
    "broken authentication": ("authn",),
    "authn session jwt": ("authn",),
    "authentication jwt": ("authn",),
    "default credentials": ("authn",),
    "json web token vulnerabilities": ("authn",),
    "path traversal": ("path-traversal",),
    "directory traversal": ("path-traversal",),
    "local file inclusion": ("path-traversal",),
    "file inclusion": ("path-traversal",),
    "lfi": ("path-traversal",),
    "rfi": ("path-traversal",),
    "lfi rfi": ("path-traversal",),
    "path traversal lfi rfi": ("path-traversal",),
    "ssrf": ("ssrf",),
    "xss": ("xss",),
    "bfla": ("bfla",),
    "authn": ("authn",),
    "insecure direct object reference": ("bola",),
    "authentication jwt vulnerabilities": ("authn",),
    "bola": ("bola",),
    "direct object reference": ("bola",),
    "jwt": ("authn",),
    "nosql": ("nosqli",),
    "sca": ("dependency",),
    "dependency cve scanning": ("dependency",),
    "file upload": ("file-upload",),
    "unrestricted file upload": ("file-upload",),
    "insecure file uploads": ("file-upload",),
    "dependency scanning": ("dependency",),
    "vulnerable dependencies": ("dependency",),
}
_LABEL_FOLD_RE = re.compile(r"[^a-z0-9]+")
# The exclusion names are canonical spellings too. Read only here; exclusion matching stays strict.
_LABEL_LOOKUP = {
    **{
        _LABEL_FOLD_RE.sub(" ", name.lower()): (key,)
        for name, key in ROE_EXCLUSION_CLASS.items()
        if key in CLASS_CATALOG
    },
    **_RISK_LABEL_CLASS,
}


def classes_for_risk_label(risk_area: str) -> tuple[str, ...]:
    """Class keys a free-text label names through the lookup, or () when it is not listed.

    A trailing ": detail" is dropped. The whole label is looked up first, then each part of a
    compound label split on "/", ";", ",", "|" or parentheses.
    A part that is exactly a catalog key also counts. Nothing else is guessed."""
    head = risk_area.split(":", 1)[0].lower()

    def fold(text: str) -> str:
        return _LABEL_FOLD_RE.sub(" ", text).strip()

    keys: list[str] = []
    for candidate in [head, *re.split(r"[/;,|()]", head)]:
        keys.extend(_LABEL_LOOKUP.get(fold(candidate), ()))
        if candidate.strip() in CLASS_CATALOG:
            keys.append(candidate.strip())
    return tuple(dict.fromkeys(keys))


def catalog_class_key(value: object) -> str | None:
    """The one catalog class a filed key names. The planner may pass a listed spelling
    ("sql-injection") in place of the key."""
    if not isinstance(value, str):
        return None
    if value in CLASS_CATALOG:
        return value
    named = classes_for_risk_label(value)
    return named[0] if len(named) == 1 else None


def classes_for_row(row: object) -> set[str]:
    """Attribute a coverage row using its risk label and leading class key."""
    risk_area = row.get("risk_area") if isinstance(row, dict) else None
    if not isinstance(risk_area, str):
        return set()
    keys = set(classes_for_risk_label(risk_area))
    match = re.match(r"[a-z0-9_-]+", risk_area.strip().lower())
    if match:
        keys.add(match.group(0))
    return keys
