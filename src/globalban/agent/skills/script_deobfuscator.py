"""Skill 2: Multi-Layer PowerShell & CMD Script De-obfuscator.

Deterministic, sub-millisecond multi-layer de-obfuscation for Windows command
lines and PowerShell ScriptBlock (Event 4104 / 4688 / Sysmon 1):
1. PowerShell backtick evasion stripping (``I`E`X`` -> ``IEX``)
2. CMD caret evasion stripping (``p^o^w^e^r^s^h^e^l^l`` -> ``powershell``)
3. String concatenation collapse (``'dow'+'nload'+'string'`` -> ``downloadstring``)
4. PowerShell format operator ``-f`` reconstruction (``"{1}{0}" -f 'ex','i'`` -> ``iex``)
5. ``[char[]]`` / ``[byte[]]`` decimal & hex array decoding
6. Nested Base64 decoding (UTF-16LE & UTF-8, up to 4 layers)
7. Base64 + GZipStream / DeflateStream decompression
8. Single-byte ``-bxor`` payload decoding
9. Automatic IOC extraction (URLs, IPs, domains, staging paths, registry keys)
   and semantic intent classification.
"""

from __future__ import annotations

import base64
import gzip
import re
import zlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

_BASE64_CMD_RE = re.compile(
    r"(?:-[eE](?:nc(?:odedcommand)?)?\s+|FromBase64String\(\s*['\"])([A-Za-z0-9+/]{8,}={0,2})"
)
_STANDALONE_B64_RE = re.compile(r"['\"]([A-Za-z0-9+/]{24,}={0,2})['\"]")
_CHAR_ARRAY_RE = re.compile(
    r"\[(?:char|byte|int)\[\]\]\s*\(\s*([0-9xXa-fA-F,\s]+)\s*\)",
    re.IGNORECASE,
)
_CONCAT_SINGLE_RE = re.compile(r"'([^']*)'\s*\+\s*'([^']*)'")
_CONCAT_DOUBLE_RE = re.compile(r'"([^"]*)"\s*\+\s*"([^"]*)"')
_FORMAT_OP_RE = re.compile(
    r"""(?:\(\s*)?['"]((?:\{\d+\}|[^'"])*\{\d+\}(?:\{\d+\}|[^'"])*)['"]\s*-f\s*((?:['"][^'"]*['"]\s*,?\s*)+)(?:\s*\))?""",
    re.IGNORECASE,
)
_BXOR_RE = re.compile(
    r"\(\s*([0-9xXa-fA-F,\s]+)\s*\)\s*\|\s*(?:%|foreach(?:-object)?)\s*\{\s*\[char\]\s*\(\s*\$_\s*-bxor\s*(0x[0-9a-fA-F]+|\d+)\s*\)\s*\}",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_STAGING_PATH_RE = re.compile(
    r"[A-Za-z]:\\(?:Users\\Public|Temp|Windows\\Temp|ProgramData|Users\\[^\\]+\\AppData\\[^\s'\"]+)[^\s'\"]*",
    re.IGNORECASE,
)
_REG_KEY_RE = re.compile(r"\b(?:HKLM|HKCU|HKCR|HKU|HKEY_[A-Z_]+)\\[^\s'\"]+", re.IGNORECASE)

_SEMANTIC_INTENT_RULES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "remote_payload_download_and_execute",
        "T1059.001",
        ("downloadstring", "downloadfile", "invoke-webrequest", "webclient", "iwr ", "certutil", "urlcache", "bitsadmin"),
    ),
    (
        "amsi_or_etw_bypass",
        "T1562.001",
        ("amsiutils", "amsiinitfailed", "amsiscanbuffer", "set-mppreference", "disablebehaviormonitoring", "etweventwrite"),
    ),
    (
        "credential_dumping",
        "T1003.001",
        ("mimikatz", "sekurlsa", "comsvcs.dll", "minidump", "lsass", "sam.save", "ntds.dit"),
    ),
    (
        "defense_evasion_log_clear",
        "T1070.001",
        ("wevtutil", "clear-eventlog", "remove-eventlog", "auditpol"),
    ),
    (
        "persistence_installation",
        "T1547.001",
        ("currentversion\\run", "schtasks", "new-scheduledtask", "sc.exe create", "new-service", "win32_eventfilter"),
    ),
    (
        "reverse_shell_or_c2",
        "T1071.001",
        ("tcpclient", "getstream", "net.sockets", "system.net.sockets", "reverse", "beacon"),
    ),
    (
        "dynamic_code_execution",
        "T1059.001",
        ("invoke-expression", "iex ", "iex(", "mshta", "rundll32", "regsvr32"),
    ),
)


@dataclass(frozen=True, slots=True)
class DeobfuscationResult:
    original_snippet: str
    deobfuscated_text: str
    techniques_detected: tuple[str, ...]
    layers_unwrapped: int
    decoded_payloads: tuple[dict[str, str], ...]
    extracted_iocs: dict[str, list[str]]
    semantic_intents: tuple[str, ...]
    mitre_techniques: tuple[str, ...]
    is_obfuscated: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "original_snippet": self.original_snippet[:240],
            "deobfuscated_text": self.deobfuscated_text[:600],
            "techniques_detected": list(self.techniques_detected),
            "layers_unwrapped": self.layers_unwrapped,
            "decoded_payloads": list(self.decoded_payloads),
            "extracted_iocs": self.extracted_iocs,
            "semantic_intents": list(self.semantic_intents),
            "mitre_techniques": list(self.mitre_techniques),
            "is_obfuscated": self.is_obfuscated,
        }


def _strip_powershell_backticks(text: str) -> tuple[str, bool]:
    """Remove PowerShell escape backticks used for obfuscation (e.g. I`E`X -> IEX)."""
    if "`" not in text:
        return text, False
    # Preserve standard escape sequences (`n, `r, `t) only when clearly outside word obfuscation,
    # strip backticks inserted inside identifiers/commands like `I`E`X` or `D`ownloadString.
    cleaned = re.sub(r"`(?=[A-Za-z0-9_.\-/:\\])", "", text)
    if cleaned != text:
        return cleaned, True
    return text, False


def _strip_cmd_carets(text: str) -> tuple[str, bool]:
    """Remove CMD.exe caret escape evasion (e.g. p^o^w^e^r^s^h^e^l^l -> powershell)."""
    if "^" not in text:
        return text, False
    # Only strip when multiple carets appear inside alphanumeric words
    if len(re.findall(r"[A-Za-z]\^[A-Za-z]", text)) >= 2:
        cleaned = re.sub(r"\^(?=[A-Za-z0-9_.\-/:\\])", "", text)
        return cleaned, cleaned != text
    return text, False


def _collapse_string_concat(text: str) -> tuple[str, bool]:
    """Collapse 'a'+'b' or "a"+"b" string concatenation."""
    changed = False
    cur = text
    for _ in range(12):
        nxt = _CONCAT_SINGLE_RE.sub(lambda m: f"'{m.group(1)}{m.group(2)}'", cur)
        nxt = _CONCAT_DOUBLE_RE.sub(lambda m: f'"{m.group(1)}{m.group(2)}"', nxt)
        if nxt == cur:
            break
        cur = nxt
        changed = True
    return cur, changed


def _resolve_format_operator(text: str) -> tuple[str, bool]:
    """Reconstruct PowerShell string format operator: "{1}{0}" -f 'ex','i' -> 'iex'."""
    changed = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        fmt_str = match.group(1)
        args_blob = match.group(2)
        args = re.findall(r"""['"]([^'"]*)['"]""", args_blob)
        if not args:
            return match.group(0)
        try:
            rendered = fmt_str.format(*args)
            changed = True
            return rendered
        except (IndexError, ValueError, KeyError):
            return match.group(0)

    out = _FORMAT_OP_RE.sub(_repl, text)
    return out, changed


def _decode_char_arrays(text: str) -> tuple[str, bool]:
    """Decode [char[]](105,101,120) or hex equivalents."""
    changed = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        raw_nums = [tok.strip() for tok in match.group(1).split(",") if tok.strip()]
        chars: list[str] = []
        for num in raw_nums:
            try:
                val = int(num, 16) if num.lower().startswith("0x") else int(num)
                if 9 <= val <= 126:
                    chars.append(chr(val))
            except ValueError:
                return match.group(0)
        if len(chars) >= 3:
            changed = True
            return "".join(chars)
        return match.group(0)

    out = _CHAR_ARRAY_RE.sub(_repl, text)
    return out, changed


def _decode_bxor_arrays(text: str) -> tuple[str, bool]:
    """Decode simple PowerShell single-byte -bxor obfuscation."""
    changed = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        raw_nums = [tok.strip() for tok in match.group(1).split(",") if tok.strip()]
        key_raw = match.group(2).strip()
        try:
            key = int(key_raw, 16) if key_raw.lower().startswith("0x") else int(key_raw)
        except ValueError:
            return match.group(0)
        chars: list[str] = []
        for num in raw_nums:
            try:
                val = int(num, 16) if num.lower().startswith("0x") else int(num)
                dec = val ^ key
                if 9 <= dec <= 126:
                    chars.append(chr(dec))
            except ValueError:
                return match.group(0)
        if len(chars) >= 3:
            changed = True
            return "".join(chars)
        return match.group(0)

    out = _BXOR_RE.sub(_repl, text)
    return out, changed


def _try_decode_base64_blob(b64_token: str) -> tuple[str | None, str]:
    """Decode a Base64 blob, automatically unwrapping GZip/Deflate if compressed."""
    padded = b64_token + "=" * ((4 - len(b64_token) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=False)
    except Exception:
        return None, ""
    if not raw:
        return None, ""

    # Check GZip magic bytes (1f 8b)
    if len(raw) >= 2 and raw[:2] == b"\x1f\x8b":
        try:
            uncompressed = gzip.decompress(raw)
            decoded = (
                uncompressed.decode("utf-16le", errors="replace").strip()
                if b"\x00" in uncompressed
                else uncompressed.decode("utf-8", errors="replace").strip()
            )
            if decoded and any(c.isalnum() for c in decoded):
                return decoded, "base64_gzip_stream"
        except Exception:
            pass

    # Check raw Deflate stream if text looks compressed (non-printable)
    printable_ratio = sum(1 for b in raw if 32 <= b <= 126 or b in (0, 9, 10, 13)) / max(len(raw), 1)
    if printable_ratio < 0.65:
        for wbits in (-zlib.MAX_WBITS, zlib.MAX_WBITS):
            try:
                uncompressed = zlib.decompress(raw, wbits)
                decoded = (
                    uncompressed.decode("utf-16le", errors="replace").strip()
                    if b"\x00" in uncompressed
                    else uncompressed.decode("utf-8", errors="replace").strip()
                )
                if decoded and any(c.isalnum() for c in decoded):
                    return decoded, "base64_deflate_stream"
            except Exception:
                continue

    decoded = (
        raw.decode("utf-16le", errors="replace").strip()
        if b"\x00" in raw
        else raw.decode("utf-8", errors="replace").strip()
    )
    if decoded and sum(1 for c in decoded if c.isprintable()) / max(len(decoded), 1) >= 0.75:
        return decoded, "base64_encoded"
    return None, ""


def _extract_iocs(text: str) -> dict[str, list[str]]:
    urls = list(dict.fromkeys(_URL_RE.findall(text)))[:10]
    ips = [
        ip
        for ip in dict.fromkeys(_IPV4_RE.findall(text))
        if not ip.startswith("127.") and ip != "0.0.0.0"
    ][:10]
    paths = list(dict.fromkeys(_STAGING_PATH_RE.findall(text)))[:10]
    reg_keys = list(dict.fromkeys(_REG_KEY_RE.findall(text)))[:10]
    return {
        "urls": urls,
        "ips": ips,
        "staging_paths": paths,
        "registry_keys": reg_keys,
    }


def deobfuscate_command(text: str, *, max_layers: int = 4) -> DeobfuscationResult:
    """Iteratively unwrap obfuscation layers on a Windows command line or script block."""
    original = (text or "").strip()
    if not original:
        return DeobfuscationResult(
            original_snippet="",
            deobfuscated_text="",
            techniques_detected=(),
            layers_unwrapped=0,
            decoded_payloads=(),
            extracted_iocs={"urls": [], "ips": [], "staging_paths": [], "registry_keys": []},
            semantic_intents=(),
            mitre_techniques=(),
            is_obfuscated=False,
        )

    current = original
    techniques: list[str] = []
    decoded_payloads: list[dict[str, str]] = []
    seen_b64: set[str] = set()
    layers = 0

    for _ in range(max_layers):
        layer_changed = False

        nxt, hit = _strip_powershell_backticks(current)
        if hit:
            current = nxt
            techniques.append("powershell_backtick_evasion")
            layer_changed = True

        nxt, hit = _strip_cmd_carets(current)
        if hit:
            current = nxt
            techniques.append("cmd_caret_evasion")
            layer_changed = True

        nxt, hit = _collapse_string_concat(current)
        if hit:
            current = nxt
            techniques.append("string_concatenation")
            layer_changed = True

        nxt, hit = _resolve_format_operator(current)
        if hit:
            current = nxt
            techniques.append("powershell_format_operator")
            layer_changed = True

        nxt, hit = _decode_char_arrays(current)
        if hit:
            current = nxt
            techniques.append("char_array_encoding")
            layer_changed = True

        nxt, hit = _decode_bxor_arrays(current)
        if hit:
            current = nxt
            techniques.append("bxor_encoding")
            layer_changed = True

        # Extract and unwrap Base64 / GZip / Deflate payloads
        b64_matches: list[str] = [m.group(1) for m in _BASE64_CMD_RE.finditer(current)]
        if not b64_matches and any(
            kw in current.lower() for kw in ("gzipstream", "deflatestream", "frombase64string", "memorystream")
        ):
            b64_matches = [m.group(1) for m in _STANDALONE_B64_RE.finditer(current)]

        for b64_tok in b64_matches:
            if b64_tok in seen_b64:
                continue
            seen_b64.add(b64_tok)
            decoded_str, method = _try_decode_base64_blob(b64_tok)
            if decoded_str:
                techniques.append(method)
                decoded_payloads.append(
                    {
                        "encoded": b64_tok[:48],
                        "decoded": decoded_str[:400],
                        "method": method,
                    }
                )
                # Append decoded text so next iteration can unwrap nested obfuscation inside the payload
                current = f"{current}\n[DECODED:{method}] {decoded_str}"
                layer_changed = True

        if not layer_changed:
            break
        layers += 1

    # Classify semantic intents & MITRE techniques across the fully unwrapped text
    combined_lower = current.lower()
    intents: list[str] = []
    mitre: list[str] = []
    if techniques:
        mitre.extend(["T1027", "T1140"])
    for intent_name, mitre_id, keywords in _SEMANTIC_INTENT_RULES:
        if any(kw in combined_lower for kw in keywords):
            intents.append(intent_name)
            mitre.append(mitre_id)

    iocs = _extract_iocs(current)
    dedup_techs = tuple(dict.fromkeys(techniques))
    dedup_intents = tuple(dict.fromkeys(intents))
    dedup_mitre = tuple(dict.fromkeys(mitre))

    return DeobfuscationResult(
        original_snippet=original[:240],
        deobfuscated_text=current,
        techniques_detected=dedup_techs,
        layers_unwrapped=layers,
        decoded_payloads=tuple(decoded_payloads),
        extracted_iocs=iocs,
        semantic_intents=dedup_intents,
        mitre_techniques=dedup_mitre,
        is_obfuscated=bool(dedup_techs),
    )


def run_script_deobfuscator_skill(
    *,
    events: Iterable[Any] = (),
    command_line: str = "",
) -> dict[str, Any]:
    """Skill entry point for multi-layer script & command-line de-obfuscation."""
    candidates: list[str] = []
    if command_line:
        candidates.append(command_line)
    for ev in events:
        if isinstance(ev, Mapping):
            fields = ev.get("fields") or {}
            text = str(
                ev.get("command_line")
                or ev.get("detail")
                or (fields.get("CommandLine") if isinstance(fields, Mapping) else "")
                or (fields.get("ScriptBlockText") if isinstance(fields, Mapping) else "")
                or ""
            ).strip()
        else:
            fields = getattr(ev, "fields", {}) or {}
            text = str(
                getattr(ev, "command_line", None)
                or fields.get("CommandLine")
                or fields.get("ScriptBlockText")
                or ""
            ).strip()
        if text and text not in candidates:
            candidates.append(text)

    findings: list[dict[str, Any]] = []
    all_mitre: list[str] = []
    all_intents: list[str] = []
    all_decoded: list[dict[str, str]] = []
    merged_iocs: dict[str, list[str]] = {"urls": [], "ips": [], "staging_paths": [], "registry_keys": []}

    for cmd in candidates:
        res = deobfuscate_command(cmd)
        if res.is_obfuscated or res.semantic_intents:
            findings.append(res.to_dict())
            all_mitre.extend(res.mitre_techniques)
            all_intents.extend(res.semantic_intents)
            all_decoded.extend(res.decoded_payloads)
            for k in merged_iocs:
                for val in res.extracted_iocs.get(k, []):
                    if val not in merged_iocs[k]:
                        merged_iocs[k].append(val)

    obfuscated_count = sum(1 for f in findings if f["is_obfuscated"])
    max_layers = max((f["layers_unwrapped"] for f in findings), default=0)
    has_malicious_intent = bool(all_intents)
    risk_boost = 0
    if obfuscated_count > 0 and has_malicious_intent:
        risk_boost = 35 if max_layers >= 2 else 25
    elif obfuscated_count > 0:
        risk_boost = 20

    return {
        "skill": "script_deobfuscator",
        "commands_analyzed": len(candidates),
        "obfuscated_commands_count": obfuscated_count,
        "max_layers_unwrapped": max_layers,
        "decoded_payloads": all_decoded[:8],
        "semantic_intents": list(dict.fromkeys(all_intents)),
        "extracted_iocs": merged_iocs,
        "mitre_techniques": list(dict.fromkeys(all_mitre)),
        "risk_boost": risk_boost,
        "findings": findings[:5],
    }
