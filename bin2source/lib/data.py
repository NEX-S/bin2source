from __future__ import annotations
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ida_domain import Database

def export_string_literals(db: Database, output_dir: Path) -> int:
    src_dir = output_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    strings_path = src_dir / "strings.c"
    
    strings_list = list(db.strings)
    
    with open(strings_path, "w") as f:
        f.write("// Auto-generated string literals from IDA Pro\n")
        f.write(f"// Generated: {datetime.now().isoformat()}\n\n")
        
        for s in strings_list:
            name = db.names.get_at(s.address) or f"str_{s.address:X}"
            
            content = str(s)
            escaped = content.replace('\\', '\\\\').replace('"', '\\"')
            escaped = escaped.replace('\n', '\\n').replace('\r', '\\r')
            escaped = escaped.replace('\t', '\\t').replace('\0', '\\0')
            
            f.write(f"// @ 0x{s.address:X}\n")
            f.write(f'const char {name}[] = "{escaped}";\n\n')
    
    return len(strings_list)




def export_global_data(db: Database, output_dir: Path, decompiled_segments: set[str]) -> int:
    import ida_bytes
    
    src_dir = output_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    
    from collections import defaultdict
    segment_data = defaultdict(list)
    string_addrs = {s.address: str(s) for s in db.strings}
    
    for seg in db.segments:
        seg_name = db.segments.get_name(seg)
        
        if seg_name in decompiled_segments:
            continue
            
        lower_name = str(seg_name).lower()
        # Skip segments that have no meaningful data or are covered elsewhere
        if "extern" in lower_name or "plt" in lower_name or "abs" in lower_name:
            continue
        if "got" in lower_name:
            continue
        if "eh_frame" in lower_name or "init" in lower_name or "fini" in lower_name:
            continue
            
        if seg.start_ea == 0:
            continue

        for ea, name in db.names:
            if seg.start_ea <= ea < seg.end_ea:
                value_str = None
                
                # Check if it's a string
                if ea in string_addrs:
                    s = string_addrs[ea]
                    escaped = s.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\r', '\\r')
                    if len(escaped) > 200: # Increased limit
                        escaped = escaped[:197] + "..."
                    value_str = f'"{escaped}"'
                else:
                    qword = ida_bytes.get_qword(ea)
                    # Resolve symbol if possible
                    try:
                        target_name = db.names.get_at(qword)
                    except Exception:
                        target_name = None

                    if target_name:
                            value_str = f"&{target_name} (0x{qword:X})"
                    else:
                            value_str = f"0x{qword:X}"
                
                segment_data[seg_name].append((ea, name, value_str))
    
    exported_count = 0
    for seg_name, items in segment_data.items():
        if not items:
            continue
            
        safe_name = str(seg_name).lower().replace(".", "_").replace(" ", "_")
        c_path = src_dir / f"segment_{safe_name}.c"
        
        with open(c_path, "w") as f:
            f.write(f"// Data segment: {seg_name}\n")
            f.write(f"// Named symbols: {len(items)}\n\n")
            
            for ea, name, value in sorted(items):
                if value:
                    f.write(f"// 0x{ea:X}\n")
                    f.write(f"const auto {name} = {value};\n\n")
                else:
                    f.write(f"// 0x{ea:X}: {name}\n")
        
        exported_count += 1

    return exported_count

