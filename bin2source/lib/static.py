from __future__ import annotations
import hashlib
from typing import TYPE_CHECKING
from dataclasses import asdict
from pathlib import Path

if TYPE_CHECKING:
    from ida_domain import Database



def export_plt_got(db: Database, output_dir: Path) -> int:
    import ida_ua
    
    map_path = output_dir / "plt2got.map"
    
    plt_entries = []
    got_entries = {}
    
    for seg in db.segments:
        seg_name = db.segments.get_name(seg).lower()
        
        if "plt" in seg_name and "got" not in seg_name:
            for ea, name in db.names:
                if seg.start_ea <= ea < seg.end_ea:
                    if name and not name.startswith(("loc_", "sub_")):
                        plt_entries.append((ea, name))
                        
        elif ".got" in seg_name:
            for ea, name in db.names:
                if seg.start_ea <= ea < seg.end_ea:
                    if name and not name.startswith(("loc_", "sub_")):
                        got_entries[ea] = name

    linkage_map = []
    linked_got_addrs = set()
    
    for plt_ea, plt_name in plt_entries:
        func = db.functions.get_at(plt_ea)
        if not func:
            continue
        
        for insn in db.functions.get_instructions(func):
            mnem = ida_ua.ua_mnem(insn.ea)
            if mnem == "jmp":
                drefs = list(db.xrefs.data_refs_from_ea(insn.ea))
                if drefs:
                    target_ea = drefs[0]
                    got_name = got_entries.get(target_ea)
                    if got_name or ".got" in db.segments.get_name(db.segments.get_at(target_ea)).lower():
                         if not got_name:
                             got_name = db.names.get_at(target_ea) or f"unk_{target_ea:X}"
                         
                         linkage_map.append({
                             "plt_name": plt_name,
                             "plt_addr": plt_ea,
                             "got_name": got_name,
                             "got_addr": target_ea
                         })
                         linked_got_addrs.add(target_ea)
                         break
    
    orphan_got = [(ea, name) for ea, name in got_entries.items() if ea not in linked_got_addrs]

    with open(map_path, "w") as f:
        f.write("# PLT -> GOT Linkage Map\n")
        f.write("# Format: PLT_Stub @ PLT_Addr -> GOT_Entry @ GOT_Addr\n\n")
        
        for item in sorted(linkage_map, key=lambda x: x["plt_addr"]):
            f.write(f"{item['plt_name']} @ 0x{item['plt_addr']:X} -> {item['got_name']} @ 0x{item['got_addr']:X}\n")
        
        if orphan_got:
            f.write("\n# Orphan GOT Entries (no PLT linkage)\n")
            f.write("# These may be global data pointers or lazily resolved symbols.\n\n")
            for ea, name in sorted(orphan_got):
                f.write(f"{name} @ 0x{ea:X}\n")
    
    return len(linkage_map) + len(orphan_got)


def export_disassembly(db: Database, output_dir: Path, processed_segs: set[str]) -> tuple[int, list]:
    disasm_dir = output_dir / "disasm"
    disasm_dir.mkdir(parents=True, exist_ok=True)
    
    segments_list = list(db.segments)
    seg_name_to_seg = {db.segments.get_name(seg): seg for seg in segments_list}
    
    total_funcs = 0
    asm_index = []
    
    for seg_name in processed_segs:
        seg = seg_name_to_seg[seg_name]
            
        safe_seg_name = str(seg_name).replace(".", "_").replace(" ", "_").lower()
        seg_asm_dir = disasm_dir / f"segment_{safe_seg_name}"
        seg_asm_dir.mkdir(parents=True, exist_ok=True)
        
        for func in db.functions:
            if not (seg.start_ea <= func.start_ea < seg.end_ea):
                continue
                
            func_name = db.names.get_at(func.start_ea) or f"sub_{func.start_ea:X}"
            safe_func_name = func_name.replace(".", "_").replace("@", "_").replace("$", "_")
            asm_path = seg_asm_dir / f"{safe_func_name}.asm"
            
            with open(asm_path, "w") as f:
                f.write(f"; Function: {func_name} @ 0x{func.start_ea:X}\n")
                f.write(f"; Segment: {seg_name}\n\n")
                
                disasm_lines = db.functions.get_disassembly(func)
                for line in disasm_lines:
                    f.write(f"{line}\n")
            
            asm_index.append({
                "name": func_name,
                "asm": str(asm_path.relative_to(output_dir))
            })
            total_funcs += 1
    
    return total_funcs, asm_index


def export_imports(db: Database, output_dir: Path) -> int:
    return 0


def export_stack_frames(db: Database, output_dir: Path) -> int:
    import ida_hexrays
    
    map_path = output_dir / "stack_frames.map"
    count = 0

    with open(map_path, "w") as f:
        f.write("# Stack Frame Layouts (Hex-Rays)\n")
        f.write("# [location]  name  width\n\n")
        
        for func in db.functions:
            func_name = db.names.get_at(func.start_ea) or f"sub_{func.start_ea:X}"
            
            cfunc = ida_hexrays.decompile(func.start_ea)
            if not cfunc:
                continue
            
            stack_vars = []
            for lv in cfunc.get_lvars():
                if lv.is_stk_var():
                    stack_vars.append((lv.name, lv.width))

            if stack_vars:
                f.write(f"{func_name} @ 0x{func.start_ea:X}\n")
                for name, width in stack_vars:
                        f.write(f"  [stack] {name:<20} size={width}\n")
                f.write("\n")
                count += 1

    if count == 0:
        if map_path.exists():
            map_path.unlink()
            
    return count


def export_function_signatures(db: Database, output_dir: Path) -> int:
    import ida_hexrays
    import ida_typeinf
    
    map_path = output_dir / "signatures.map"
    count = 0
    
    with open(map_path, "w") as f:
        f.write("# Function Signatures\n# name: signature\n\n")
        
        for func in db.functions:
            func_name = db.names.get_at(func.start_ea) or f"sub_{func.start_ea:X}"
            cfunc = ida_hexrays.decompile(func.start_ea)
            if cfunc and cfunc.type:
                f.write(f"{func_name}: {cfunc.type}\n")
                count += 1
    
    if count == 0 and map_path.exists():
        map_path.unlink()
            
    return count


def export_vtables(db: Database, output_dir: Path) -> int:
    import ida_bytes
    
    map_path = output_dir / "vtables.map"
    count = 0
    
    # Look for vtables in .data.rel.ro or .rodata
    vtable_segments = []
    for seg in db.segments:
        seg_name = db.segments.get_name(seg).lower()
        if "data.rel.ro" in seg_name or "rodata" in seg_name:
            vtable_segments.append(seg)
    
    with open(map_path, "w") as f:
        f.write("# Potential VTables\n")
        f.write("# vtable_name @ addr\n#   [idx] target_func\n\n")
        
        for seg in vtable_segments:
            for ea, name in db.names:
                if seg.start_ea <= ea < seg.end_ea:
                    if name.startswith("off_") or "vtable" in name.lower() or "vftable" in name.lower():
                        f.write(f"{name} @ 0x{ea:X}\n")
                        
                        for i in range(20):
                            ptr_ea = ea + i * 8
                        target = ida_bytes.get_qword(ptr_ea)
                        if target == 0 or target == 0xFFFFFFFFFFFFFFFF:
                            break
                        target_name = db.names.get_at(target) or f"sub_{target:X}"
                        f.write(f"  [{i}] {target_name} @ 0x{target:X}\n")
                        f.write("\n")
                        count += 1
    
    if count == 0 and map_path.exists():
        map_path.unlink()
            
    return count


def export_switch_tables(db: Database, output_dir: Path) -> int:
    import ida_nalt
    import ida_bytes
    
    map_path = output_dir / "switch_tables.map"
    count = 0
    
    with open(map_path, "w") as f:
        f.write("# Switch/Jump Tables\n")
        f.write("# switch @ addr (in func)\n#   case N -> target\n\n")
        
        for func in db.functions:
            func_name = db.names.get_at(func.start_ea) or f"sub_{func.start_ea:X}"
            
            for insn in db.functions.get_instructions(func):
                si = ida_nalt.get_switch_info(insn.ea)
                if si:
                    f.write(f"switch @ 0x{insn.ea:X} (in {func_name})\n")
                    f.write(f"  cases: {si.get_jtable_size()}\n")
                    
                    jt_ea = si.jumps
                    for i in range(min(si.get_jtable_size(), 50)):
                        if si.get_jtable_element_size() == 4:
                            target = ida_bytes.get_dword(jt_ea + i * 4)
                        else:
                            target = ida_bytes.get_qword(jt_ea + i * 8)
                        
                        if si.is_subtract():
                            target = si.elbase - target
                        else:
                            target = si.elbase + target
                        
                        f.write(f"  case {i} -> 0x{target:X}\n")
                    
                    f.write("\n")
                    count += 1
    
    if count == 0 and map_path.exists():
        map_path.unlink()
            
    return count


def export_library_matches(db: Database, output_dir: Path) -> int:
    import ida_funcs
    
    map_path = output_dir / "library_matches.map"
    count = 0
    
    with open(map_path, "w") as f:
        f.write("# Library Function Matches (FLIRT)\n")
        f.write("# addr  name  [library]\n\n")
        
        for func in db.functions:
            flags = ida_funcs.get_func_flags(func.start_ea)
            if flags is not None and (flags & ida_funcs.FUNC_LIB):
                func_name = db.names.get_at(func.start_ea) or f"sub_{func.start_ea:X}"
                f.write(f"0x{func.start_ea:08X}  {func_name}  [lib]\n")
                count += 1
    
    if count == 0 and map_path.exists():
        map_path.unlink()
            
    return count





def export_call_graph(db: Database, output_dir: Path) -> int:
    cg_path = output_dir / "call_graph.md"
    
    code_segments = set()
    for seg in db.segments:
        seg_name = db.segments.get_name(seg).lower()
        if any(x in seg_name for x in [".text", ".init", ".fini", ".plt"]):
            code_segments.add((seg.start_ea, seg.end_ea))
    
    def is_code_address(ea):
        for start, end in code_segments:
            if start <= ea < end:
                return True
        return False
    
    roots = []
    for func in db.functions:
        func_name = db.names.get_at(func.start_ea)
        if func_name == "main":
            roots.append((func.start_ea, "main"))
            break
    
    if not roots:
        for func in db.functions:
            func_name = db.names.get_at(func.start_ea)
            if func_name in ("start", "_start"):
                roots.append((func.start_ea, func_name))
                break
    
    if not roots:
        for entry in db.entries:
            if is_code_address(entry.address):
                roots.append((entry.address, entry.name))
    
    MAX_DEPTH = 3
    
    total_nodes = 0
    visited = set()
    
    with open(cg_path, "w") as f:
        f.write("# Call Graph (Depth 3)\n\n")
        
        def print_tree(ea, depth):
            nonlocal total_nodes
            if depth > MAX_DEPTH:
                return
            if ea in visited:
                return
            visited.add(ea)
                
            callees = []
            func = db.functions.get_at(ea)
            if func:
                for insn in db.functions.get_instructions(func):
                     for callee_ea in db.xrefs.calls_from_ea(insn.ea):
                         callees.append(callee_ea)
            
            unique_callees = sorted(list(set(callees)))
            
            for callee_ea in unique_callees:
                callee_name = db.names.get_at(callee_ea) or f"sub_{callee_ea:X}"
                indent = "  " * depth
                f.write(f"{indent}- {callee_name} @ 0x{callee_ea:X}\n")
                total_nodes += 1
                print_tree(callee_ea, depth + 1)

        for root_ea, root_name in roots:
            f.write(f"- {root_name} @ 0x{root_ea:X}\n")
            total_nodes += 1
            print_tree(root_ea, 1)
            f.write("\n")

    return total_nodes



def generate_readme(db: Database, output_dir: Path, binary_path: Path) -> None:
    readme_path = output_dir / "BASIC_INFO.md"

    binary_bytes = binary_path.read_bytes()
    md5_hash = hashlib.md5(binary_bytes).hexdigest()
    sha256_hash = hashlib.sha256(binary_bytes).hexdigest()

    metadata = asdict(db.metadata)
    functions = list(db.functions)
    strings = list(db.strings)
    entries = list(db.entries)

    with open(readme_path, "w") as f:
        f.write("BINARY ANALYSIS REPORT\n")
        f.write("=" * 40 + "\n\n")

        # Binary Info
        f.write("[Binary]\n")
        f.write(f"  Filename: {binary_path.name}\n")
        f.write(f"  MD5:      {md5_hash}\n")
        f.write(f"  SHA256:   {sha256_hash}\n")
        f.write(f"  Size:     {len(binary_bytes):,} bytes\n\n")

        # Checksec-style Security Info
        f.write("[Security]\n")
        f.write(f"  Arch:   {metadata.get('processor_name', 'unknown')}\n")
        f.write(f"  Bits:   {64 if metadata.get('is_64bit') else 32}\n")
        f.write(f"  Endian: {'little' if metadata.get('is_little_endian') else 'big'}\n")
        f.write(f"  OS:     {metadata.get('file_type', 'unknown')}\n")
        f.write("  (For NX/RELRO/Canary, run: checksec --file=<binary>)\n\n")
        
        # Segment Table
        f.write("[Segments]\n")
        try:
            for seg in db.segments:
                seg_name = db.segments.get_name(seg)
                vma = seg.start_ea
                size = seg.end_ea - seg.start_ea
                perms = getattr(seg, 'perm', 0)
                perm_str = ""
                perm_str += "R" if perms & 4 else "-"
                perm_str += "W" if perms & 2 else "-"
                perm_str += "X" if perms & 1 else "-"
                f.write(f"  {seg_name:<20} 0x{vma:08X}  0x{size:06X}  {perm_str}\n")
        except Exception as e:
            f.write(f"  Error: {e}\n")
        f.write("\n")

        # Statistics
        f.write("[Statistics]\n")
        f.write(f"  Functions:    {len(functions)}\n")
        f.write(f"  Strings:      {len(strings)}\n")
        f.write(f"  Entry Points: {len(entries)}\n\n")

        # Entry Points
        f.write("[Entry Points]\n")
        if entries:
            for entry in entries[:20]:
                f.write(f"  0x{entry.address:08X}  {entry.name}\n")
            if len(entries) > 20:
                f.write(f"  ... ({len(entries) - 20} more)\n")
        else:
            f.write("  (none)\n")
        f.write("\n")

        # Directory Structure
        f.write("[Directory]\n")
        f.write("  include/types.h       - Type definitions\n")
        f.write("  src/segment__text/    - C pseudocode\n")
        f.write("  src/segment__*.c      - Data segments\n")
        f.write("  disasm/segment__text/ - Disassembly\n")
        f.write("  plt2got.map           - PLT->GOT + orphans\n")
        f.write("  call_graph.md         - Call graph\n")
        f.write("  BASIC_INFO.md         - This file\n")
