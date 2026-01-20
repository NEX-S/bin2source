from __future__ import annotations
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING
import re

if TYPE_CHECKING:
    from ida_domain import Database

def export_types(db: Database, output_dir: Path) -> int:
    import ida_typeinf
    import ida_hexrays

    include_dir = output_dir / "include"
    include_dir.mkdir(parents=True, exist_ok=True)
    header_path = include_dir / "types.h"

    ordinals = []
    for tinfo in db.types:
        ordinal = tinfo.get_ordinal()
        if ordinal > 0:
            ordinals.append(ordinal)

    class TextCollector(ida_typeinf.text_sink_t):
        def __init__(self):
            super().__init__()
            self.text = ""

        def _print(self, s):
            self.text += s
            return 0

    sink = TextCollector()
    ida_typeinf.print_decls(sink, None, ordinals, ida_typeinf.PDF_DEF_BASE)

    sanitized_text = sink.text.replace("$", "_")
    # Remove IDA ordinal comments like /* 1 */ /* 2 */ etc.
    sanitized_text = re.sub(r'/\*\s*\d+\s*\*/\s*\n?', '', sanitized_text)

    with open(header_path, "w") as f:
        f.write("// Auto-generated type definitions from IDA Pro\n")
        f.write(f"// Generated: {datetime.now().isoformat()}\n\n")
        f.write("#pragma once\n\n")
        f.write("#include <stdint.h>\n\n")
        f.write(sanitized_text)

    return len(ordinals)





def analyze_data_access(db: Database, func, ea_strings: dict[int, str] | None = None) -> tuple[list[str], list[str]]:
    import ida_bytes
    
    reads = set()
    writes = set()
    
    for insn in db.functions.get_instructions(func):
        for xref in db.xrefs.data_refs_from_ea(insn.ea):
            if xref == 0 or xref == 0xFFFFFFFFFFFFFFFF:
                continue
            
            # Ensure address is valid memory before querying
            if not ida_bytes.is_loaded(xref):
                continue

            # Crash fast if name retrieval fails (unlikely in valid DB)
            name = db.names.get_at(xref)

            if not name:
                continue

            if name.startswith(("jpt_", "def_", "loc_", "sub_")):
                continue

            if (ea_strings and xref in ea_strings) or ida_bytes.is_strlit(ida_bytes.get_flags(xref)):
                continue

            reads.add(name)

    return sorted(list(reads)), sorted(list(writes))


def _export_single_function(db: Database, func, seg_dir: Path, mode: str, ea_comments: dict, ea_strings: dict) -> bool:
    import ida_hexrays
    from ida_lines import tag_remove
    
    func_name = db.names.get_at(func.start_ea) or f"sub_{func.start_ea:X}"
    safe_func_name = func_name.replace(".", "_").replace("@", "_").replace("$", "_")
    c_path = seg_dir / f"{safe_func_name}.c"

    with open(c_path, "w") as f:
        f.write(f"/*\n")
        f.write(f" * Function: {func_name} @ 0x{func.start_ea:X}\n")
        
        reads, writes = analyze_data_access(db, func, ea_strings)
        if reads:
            f.write(f" * Data Refs:\n")
            for r in reads:
                f.write(f" *   - {r}\n")

        caller_names = []
        for caller_ea in db.xrefs.code_refs_to_ea(func.start_ea):
            # Assume db structure is valid, fail if not
            caller_func = db.functions.get_at(caller_ea)
            caller_name = db.names.get_at(caller_ea) or db.names.get_at(caller_func.start_ea if caller_func else 0) or f"sub_{caller_ea:X}"
            caller_names.append(caller_name)
        
        if caller_names:
            from collections import Counter
            caller_counts = Counter(caller_names)
            f.write(f" * Callers:\n")
            sorted_callers = sorted(caller_counts.items(), key=lambda x: (-x[1], x[0]))
            for name, count in sorted_callers[:20]:
                    count_str = f" ({count}x)" if count > 1 else ""
                    f.write(f" *   - {name}{count_str}\n")
            if len(sorted_callers) > 20:
                f.write(f" *   - ... ({len(sorted_callers)-20} more)\n")
        
        if func.start_ea in ea_comments:
                f.write(f" * Comment: {ea_comments[func.start_ea]}\n")

        # FAIL FAST: If decompilation fails, let it crash.
        cfunc = ida_hexrays.decompile(func.start_ea)

        is_pwn = mode in ("pwn", "all")
        if cfunc:
            stack_vars = []
            for lv in cfunc.get_lvars():
                if lv.is_stk_var():
                    name = lv.name if lv.name else "(unnamed)"
                    stack_vars.append((name, lv.width))
                    
            if is_pwn and stack_vars:
                f.write(f" * Stack Frame Map:\n")
                for name, width in stack_vars:
                    f.write(f" *   [{name}] size={width}\n")

        f.write(f" */\n")

        if cfunc:
            sv = cfunc.get_pseudocode()
            
            inline_comments = {}
            for ea in range(func.start_ea + 1, func.end_ea):
                if ea in ea_comments:
                    cmt = ea_comments[ea]
                    if not cmt or any(x in cmt.lower() for x in ["jumptable", "jump table", "switch"]) or cmt.strip().isdigit():
                        continue
                    inline_comments[ea] = cmt

            for i in range(len(sv)):
                line_obj = sv[i]
                line_text = tag_remove(line_obj.line)
                
                line_ea = getattr(line_obj, "ea", 0xFFFFFFFFFFFFFFFF)
                
                annotation = ""
                if line_ea != 0xFFFFFFFFFFFFFFFF and line_ea in inline_comments:
                    annotation = inline_comments[line_ea]
                
                if annotation:
                    line_text = f"{line_text:<60} // {annotation}"

                f.write(f"{line_text}\n")
            
            return True
        else:
            f.write("// [NO PSEUDOCODE]\n")
            return False


def export_functions(db: Database, output_dir: Path, mode: str = "all") -> tuple[int, int, set[str]]:
    src_dir = output_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    
    from ida_domain.comments import CommentKind
    
    ea_comments = {}
    for cmt in db.comments.get_all(comment_kind=CommentKind.ALL):
        if cmt.comment:
            content = cmt.comment.replace('\n', ' ').strip()
            if content.startswith(("File format:", "File class:", "Data encoding:", "File version", "OS/ABI", "ABI Version", "Padding", "File type:")):
                continue
            ea_comments[cmt.ea] = content

    ea_strings = {}
    for s in db.strings:
        # Fail fast on bad string conversion? No, string conversion is safe in python.
        content = str(s).replace('\n', '\\n').replace('\r', '\\r')
        if len(content) > 30:
            content = content[:27] + "..."
        ea_strings[s.address] = content
    
    segments_list = list(db.segments)
    segments = {}
    for seg in segments_list:
        seg_name = db.segments.get_name(seg)
        segments[seg_name] = []

    functions = list(db.functions)

    for func in functions:
        assigned = False
        for seg in segments_list:
            if seg.start_ea <= func.start_ea < seg.end_ea:
                seg_name = db.segments.get_name(seg)
                segments[seg_name].append(func)
                assigned = True
                break
        if not assigned:
            if "_unknown" not in segments:
                segments["_unknown"] = []
            segments["_unknown"].append(func)

    total_decompiled = 0
    processed_segs = set()

    for seg_name, funcs in segments.items():
        if not funcs:
            continue

        lower_name = str(seg_name).lower()
        if "extern" in lower_name:
            continue
        if "plt" in lower_name or "got" in lower_name:
            continue

        safe_seg_name = str(seg_name).replace(".", "_").replace(" ", "_").lower()
        seg_dir = src_dir / f"segment_{safe_seg_name}"
        seg_dir.mkdir(parents=True, exist_ok=True)

        processed_segs.add(seg_name)

        for func in funcs:
            if _export_single_function(db, func, seg_dir, mode, ea_comments, ea_strings):
                total_decompiled += 1

    return len(functions), total_decompiled, processed_segs
