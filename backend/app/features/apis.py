"""Helpers to read smali + sensitive-API usage from androguard MethodAnalysis."""
from .knowledge import SENSITIVE_APIS

_BY_NAME = {}
for (cls, name), v in SENSITIVE_APIS.items():
    _BY_NAME.setdefault(name, []).append((cls, v))


def sensitive_calls(m) -> list[dict]:
    """Sensitive APIs this method calls directly."""
    out = []
    try:
        xrefs = m.get_xref_to()
    except Exception:  # noqa
        return out
    for _cls, callee, _off in xrefs:
        name = callee.name
        for cls, (cat, w) in _BY_NAME.get(name, []):
            if callee.class_name == cls or callee.class_name.startswith(cls[:-1]):
                out.append({"api": f"{cls[1:-1].replace('/', '.')}.{name}", "category": cat, "weight": w})
    return out


def smali_text(m, max_ins: int = 400) -> str:
    """Opcode + operands, one instruction per line (normalised, register names kept)."""
    try:
        em = m.get_method()
        lines = []
        for i, ins in enumerate(em.get_instructions()):
            if i >= max_ins:
                break
            lines.append(f"{ins.get_name()} {ins.get_output()}")
        return "\n".join(lines)
    except Exception:  # noqa
        return ""


def opcodes(m, max_ins: int = 2000) -> list[str]:
    try:
        return [ins.get_name() for i, ins in zip(range(max_ins), m.get_method().get_instructions())]
    except Exception:  # noqa
        return []


def method_id(m) -> str:
    return f"{m.class_name}->{m.name}{m.descriptor}"


def java_class_name(smali_cls: str) -> str:
    return smali_cls[1:-1].replace("/", ".") if smali_cls.startswith("L") else smali_cls
