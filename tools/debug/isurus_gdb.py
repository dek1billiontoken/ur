"""GDB pretty-printers v2 for Isurus C99 runtime types (Wave 16 Track 05).

Usage inside GDB:
    source tools/debug/isurus_gdb.py

Or in ~/.gdbinit:
    python
    import sys
    sys.path.insert(0, "/path/to/isurus/tools/debug")
    import isurus_gdb
    isurus_gdb.register_isurus_printers()
    end

Security invariant:
    Values of type ``secret[T]`` (C type ``isurus_secret_*``) are ALWAYS
    displayed as ``<REDACTED secret[T]>`` with zero child fields exposed.

All formatting helpers are pure Python 3 (stdlib only) and importable
standalone without GDB installed for deterministic unit testing.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    import gdb  # type: ignore
    import gdb.printing  # type: ignore
except ImportError:  # pragma: no cover - standalone import outside GDB
    gdb = None


MAX_DISPLAY_ITEMS = 64
MAX_STR_LEN = 256
MAX_PREVIEW_ITEMS = 8


def _escape_str(text: str, max_len: int = MAX_STR_LEN) -> str:
    truncated = len(text) > max_len
    snippet = text[:max_len] if truncated else text
    escaped = (
        snippet.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    suffix = "..." if truncated else ""
    return f'"{escaped}{suffix}"'


def _to_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except Exception:
        return default


def _to_hex(val: Any) -> str:
    if isinstance(val, str) and val.startswith(("0x", "0X")):
        return val
    try:
        return hex(int(val))
    except Exception:
        return str(val)


def _format_rc(fields: Mapping[str, Any]) -> Optional[int]:
    if "rc" in fields:
        return _to_int(fields["rc"])
    hdr = fields.get("hdr")
    if isinstance(hdr, Mapping) and "rc" in hdr:
        return _to_int(hdr["rc"])
    return None


# ---------------------------------------------------------------------------
# Pure Python standalone formatting core (shared with tests & GDB wrappers)
# ---------------------------------------------------------------------------

def format_str(fields: Mapping[str, Any], max_len: int = MAX_STR_LEN) -> Tuple[str, List[Tuple[str, Any]]]:
    """Format ``str`` / ``IsrStr`` / ``isurus_str`` / ``isurus_str_t``."""
    raw = fields.get("data", fields.get("ptr", ""))
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    length = _to_int(fields["len"], len(text)) if "len" in fields else len(text)
    rc = _format_rc(fields)
    rc_part = f", rc={rc}" if rc is not None else ""
    summary = f"{_escape_str(text, max_len)} (len={length}{rc_part})"
    children: List[Tuple[str, Any]] = [("data", raw), ("len", length)]
    if rc is not None:
        children.append(("rc", rc))
    return summary, children


def format_vec(fields: Mapping[str, Any], max_items: int = MAX_DISPLAY_ITEMS) -> Tuple[str, List[Tuple[str, Any]]]:
    """Format ``vec`` / ``IsrVec`` / ``Vec_*`` / ``isurus_vec_*``."""
    data = list(fields.get("data", []))
    length = _to_int(fields.get("len", len(data)))
    cap = _to_int(fields.get("cap", length))
    rc = _format_rc(fields)
    preview_items = [repr(x) if isinstance(x, str) else str(x) for x in data[:MAX_PREVIEW_ITEMS]]
    if len(data) > MAX_PREVIEW_ITEMS:
        preview_items.append(f"... +{len(data) - MAX_PREVIEW_ITEMS} more")
    rc_prefix = f"rc={rc}, " if rc is not None else ""
    summary = f"vec[{rc_prefix}len={length}, cap={cap}] = [{', '.join(preview_items)}]"
    children: List[Tuple[str, Any]] = []
    for idx, item in enumerate(data[:max_items]):
        children.append((f"[{idx}]", item))
    if len(data) > max_items:
        children.append((f"[... +{len(data) - max_items} more]", len(data) - max_items))
    return summary, children


def format_option(fields: Mapping[str, Any]) -> Tuple[str, List[Tuple[str, Any]]]:
    """Format ``Option_*`` / ``isurus_opt_*``."""
    is_some = bool(fields.get("is_some", False))
    if is_some:
        val = fields.get("value")
        val_text = repr(val) if isinstance(val, str) else str(val)
        return f"Some({val_text})", [("value", val)]
    return "None", []


def format_result(fields: Mapping[str, Any]) -> Tuple[str, List[Tuple[str, Any]]]:
    """Format ``Result_*`` / ``isurus_res_*``."""
    is_ok = bool(fields.get("is_ok", False))
    data = fields.get("data") if isinstance(fields.get("data"), Mapping) else fields
    if is_ok:
        val = data.get("ok")
        val_text = repr(val) if isinstance(val, str) else str(val)
        return f"Ok({val_text})", [("ok", val)]
    err = data.get("err")
    err_text = repr(err) if isinstance(err, str) else str(err)
    return f"Err({err_text})", [("err", err)]


def format_dyn_trait(type_name: str, fields: Mapping[str, Any]) -> Tuple[str, List[Tuple[str, Any]]]:
    """Format ``dyn_*`` fat pointers."""
    trait = re.sub(r"^(isurus_)?dyn_", "", type_name).strip() or "Trait"
    data = _to_hex(fields.get("data", 0))
    vtable = fields.get("vtable", 0)
    if isinstance(vtable, Mapping):
        rc_inc = _to_hex(vtable.get("rc_inc", 0))
        rc_dec = _to_hex(vtable.get("rc_dec", 0))
        vt_addr = _to_hex(vtable.get("addr", 0))
    else:
        vt_addr = _to_hex(vtable)
        rc_inc = _to_hex(fields.get("rc_inc", 0))
        rc_dec = _to_hex(fields.get("rc_dec", 0))
    summary = f"dyn {trait} {{ data={data}, vtable={vt_addr}, rc_inc={rc_inc}, rc_dec={rc_dec} }}"
    children = [
        ("data", data),
        ("vtable", vt_addr),
        ("rc_inc", rc_inc),
        ("rc_dec", rc_dec),
    ]
    return summary, children


def format_task(fields: Mapping[str, Any]) -> Tuple[str, List[Tuple[str, Any]]]:
    """Format ``Task_*`` / ``IsrTask`` / ``isurus_task_*``."""
    task_id = _to_int(fields.get("id", fields.get("task_id", 0)))
    state = str(fields.get("state", fields.get("status", "pending")))
    cancelled = bool(fields.get("cancelled", fields.get("is_cancelled", False)))
    summary = f"Task(id={task_id}, state={state}, cancelled={str(cancelled).lower()})"
    children: List[Tuple[str, Any]] = [
        ("id", task_id),
        ("state", state),
        ("cancelled", cancelled),
    ]
    if "result" in fields:
        children.append(("result", fields["result"]))
    return summary, children


def format_map(fields: Mapping[str, Any], max_items: int = MAX_DISPLAY_ITEMS) -> Tuple[str, List[Tuple[str, Any]]]:
    """Format ``Map_*`` / ``isurus_map_*``."""
    entries = list(fields.get("entries", []))
    length = _to_int(fields.get("len", len(entries)))
    cap = _to_int(fields.get("cap", length))
    rc = _format_rc(fields)
    preview_parts = []
    for entry in entries[:MAX_PREVIEW_ITEMS]:
        if isinstance(entry, Mapping):
            k, v = entry.get("key"), entry.get("val")
        elif isinstance(entry, (list, tuple)) and len(entry) >= 2:
            k, v = entry[0], entry[1]
        else:
            continue
        preview_parts.append(f"{k!r}: {v!r}")
    if len(entries) > MAX_PREVIEW_ITEMS:
        preview_parts.append(f"... +{len(entries) - MAX_PREVIEW_ITEMS} more")
    rc_prefix = f"rc={rc}, " if rc is not None else ""
    summary = f"Map[{rc_prefix}len={length}, cap={cap}] = {{{', '.join(preview_parts)}}}"
    children: List[Tuple[str, Any]] = []
    for idx, entry in enumerate(entries[:max_items]):
        if isinstance(entry, Mapping):
            children.append((f"key[{idx}]", entry.get("key")))
            children.append((f"val[{idx}]", entry.get("val")))
        elif isinstance(entry, (list, tuple)) and len(entry) >= 2:
            children.append((f"key[{idx}]", entry[0]))
            children.append((f"val[{idx}]", entry[1]))
    return summary, children


def format_set(fields: Mapping[str, Any], max_items: int = MAX_DISPLAY_ITEMS) -> Tuple[str, List[Tuple[str, Any]]]:
    """Format ``Set_*`` / ``isurus_set_*``."""
    items = list(fields.get("entries", fields.get("data", [])))
    length = _to_int(fields.get("len", len(items)))
    rc = _format_rc(fields)
    preview = [repr(x) for x in items[:MAX_PREVIEW_ITEMS]]
    if len(items) > MAX_PREVIEW_ITEMS:
        preview.append(f"... +{len(items) - MAX_PREVIEW_ITEMS} more")
    rc_prefix = f"rc={rc}, " if rc is not None else ""
    summary = f"Set[{rc_prefix}len={length}] = {{{', '.join(preview)}}}"
    children = [(f"[{idx}]", x) for idx, x in enumerate(items[:max_items])]
    return summary, children


def format_secret(type_name: str) -> Tuple[str, List[Tuple[str, Any]]]:
    """Always redact ``secret[T]`` without inspecting contents."""
    inner = re.sub(r"^(isurus_)?secret_", "", type_name).strip() or "T"
    return f"<REDACTED secret[{inner}]>", []


def format_value(type_name: str, fields: Mapping[str, Any]) -> Tuple[str, List[Tuple[str, Any]]]:
    """Dispatch any Isurus C99 runtime type name to its formatter."""
    low = type_name.strip().lower()
    if low.startswith(("isurus_secret_", "isrsecret", "secret[")):
        return format_secret(type_name)
    if low in ("str", "isrstr", "isurus_str", "isurus_str_t"):
        return format_str(fields)
    if low.startswith(("vec_", "isrvec", "isurus_vec_", "vec[")) or low == "vec":
        return format_vec(fields)
    if low.startswith(("option_", "isurus_opt_", "isropt", "opt[")) or low == "option":
        return format_option(fields)
    if low.startswith(("result_", "isurus_res_", "isrres", "res[")) or low == "result":
        return format_result(fields)
    if low.startswith(("dyn_", "isurus_dyn_", "isrdyn", "dyn ")):
        return format_dyn_trait(type_name, fields)
    if low.startswith(("task_", "isrtask", "isurus_task_", "task[")) or low == "task":
        return format_task(fields)
    if low.startswith(("map_", "isrmap", "isurus_map_", "map[")) or low == "map":
        return format_map(fields)
    if low.startswith(("set_", "isrset", "isurus_set_", "set[")) or low == "set":
        return format_set(fields)
    return str(fields), []


# ---------------------------------------------------------------------------
# GDB Pretty-Printer Adapters & Helper Commands
# ---------------------------------------------------------------------------

def _safe_gdb_fields(val) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if gdb is None:
        return out
    try:
        t = val.type.strip_typedefs()
        if t.code == gdb.TYPE_CODE_PTR:
            if int(val) == 0:
                return out
            val = val.dereference()
            t = val.type.strip_typedefs()
        for f in t.fields():
            if f.name:
                out[f.name] = val[f.name]
    except Exception:
        pass
    return out


class _BaseIsurusPrinter:
    def __init__(self, val):
        self.val = val

    def _type_name(self) -> str:
        try:
            return str(self.val.type.unqualified().name or self.val.type)
        except Exception:
            return "unknown"


class IsurusStrPrinter(_BaseIsurusPrinter):
    def to_string(self) -> str:
        fields = _safe_gdb_fields(self.val)
        return format_str(fields)[0]


class IsurusVecPrinter(_BaseIsurusPrinter):
    def to_string(self) -> str:
        return format_vec(_safe_gdb_fields(self.val))[0]

    def children(self):
        return iter(format_vec(_safe_gdb_fields(self.val))[1])

    def display_hint(self) -> str:
        return "array"


class IsurusOptionPrinter(_BaseIsurusPrinter):
    def to_string(self) -> str:
        return format_option(_safe_gdb_fields(self.val))[0]

    def children(self):
        return iter(format_option(_safe_gdb_fields(self.val))[1])


class IsurusResultPrinter(_BaseIsurusPrinter):
    def to_string(self) -> str:
        return format_result(_safe_gdb_fields(self.val))[0]

    def children(self):
        return iter(format_result(_safe_gdb_fields(self.val))[1])


class IsurusDynTraitPrinter(_BaseIsurusPrinter):
    def to_string(self) -> str:
        return format_dyn_trait(self._type_name(), _safe_gdb_fields(self.val))[0]

    def children(self):
        return iter(format_dyn_trait(self._type_name(), _safe_gdb_fields(self.val))[1])


class IsurusTaskPrinter(_BaseIsurusPrinter):
    def to_string(self) -> str:
        return format_task(_safe_gdb_fields(self.val))[0]

    def children(self):
        return iter(format_task(_safe_gdb_fields(self.val))[1])


class IsurusMapPrinter(_BaseIsurusPrinter):
    def to_string(self) -> str:
        return format_map(_safe_gdb_fields(self.val))[0]

    def children(self):
        return iter(format_map(_safe_gdb_fields(self.val))[1])

    def display_hint(self) -> str:
        return "map"


class IsurusSetPrinter(_BaseIsurusPrinter):
    def to_string(self) -> str:
        return format_set(_safe_gdb_fields(self.val))[0]

    def children(self):
        return iter(format_set(_safe_gdb_fields(self.val))[1])

    def display_hint(self) -> str:
        return "array"


class IsurusSecretPrinter(_BaseIsurusPrinter):
    def to_string(self) -> str:
        return format_secret(self._type_name())[0]

    def children(self):
        return iter(())


if gdb is not None:

    class IsurusRcCommand(gdb.Command):
        """Inspect Perceus reference count header of an Isurus value: isurus-rc <expr>."""

        def __init__(self):
            super().__init__("isurus-rc", gdb.COMMAND_DATA)

        def invoke(self, arg: str, _from_tty: bool) -> None:
            expr = arg.strip()
            if not expr:
                gdb.write("Usage: isurus-rc <expr>\n")
                return
            val = gdb.parse_and_eval(expr)
            fields = _safe_gdb_fields(val)
            rc = _format_rc(fields)
            if rc is None:
                gdb.write(f"{expr}: no Perceus rc header found\n")
            else:
                gdb.write(f"{expr}: rc={rc}\n")

    class IsurusBtCommand(gdb.Command):
        """Print a compact Isurus-filtered backtrace: isurus-bt."""

        def __init__(self):
            super().__init__("isurus-bt", gdb.COMMAND_STACK)

        def invoke(self, _arg: str, _from_tty: bool) -> None:
            frame = gdb.newest_frame()
            idx = 0
            while frame is not None:
                sal = frame.find_sal()
                fname = frame.name() or "<unknown>"
                loc = f"{sal.symtab.filename}:{sal.line}" if (sal and sal.symtab) else "??"
                gdb.write(f"#{idx} {fname} at {loc}\n")
                frame = frame.older()
                idx += 1


def build_pretty_printer():
    if gdb is None:
        return None
    pp = gdb.printing.RegexpCollectionPrettyPrinter("isurus")
    pp.add_printer("isurus_secret", r"^(isurus_)?secret_.*$", IsurusSecretPrinter)
    pp.add_printer("isurus_str", r"^(isurus_str(_t)?|IsrStr)$", IsurusStrPrinter)
    pp.add_printer("isurus_opt", r"^(isurus_opt_|Option_).*$", IsurusOptionPrinter)
    pp.add_printer("isurus_res", r"^(isurus_res_|Result_).*$", IsurusResultPrinter)
    pp.add_printer("isurus_dyn", r"^(isurus_)?dyn_.*$", IsurusDynTraitPrinter)
    pp.add_printer("isurus_task", r"^(isurus_task_|Task_|IsrTask).*$", IsurusTaskPrinter)
    pp.add_printer("isurus_vec", r"^(isurus_vec_|Vec_|IsrVec).*$", IsurusVecPrinter)
    pp.add_printer("isurus_map", r"^(isurus_map_|Map_).*$", IsurusMapPrinter)
    pp.add_printer("isurus_set", r"^(isurus_set_|Set_).*$", IsurusSetPrinter)
    return pp


def register_isurus_printers(objfile=None) -> bool:
    if gdb is None:
        return False
    pp = build_pretty_printer()
    if objfile is None:
        gdb.printing.register_pretty_printer(gdb.current_objfile(), pp, replace=True)
    else:
        gdb.printing.register_pretty_printer(objfile, pp, replace=True)
    IsurusRcCommand()
    IsurusBtCommand()
    return True


if gdb is not None:
    register_isurus_printers()
