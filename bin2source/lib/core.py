from __future__ import annotations
from pathlib import Path
import sys

from .utils import get_cache_dir
from .codegen import export_types, export_functions
from .data import export_global_data
from .static import (
    generate_readme, export_call_graph,
    export_plt_got, export_disassembly,
    generate_readme, export_call_graph,
    export_plt_got, export_disassembly,
    export_vtables
)

def export_binary(binary_path: Path, output_dir: Path, mode: str = "all") -> None:

    from ida_domain import Database
    from ida_domain.database import IdaCommandOptions

    cache_dir = get_cache_dir(binary_path)
    db_path = cache_dir / f"{binary_path.stem}.i64"

    ida_options = IdaCommandOptions(
        auto_analysis=True,
        new_database=True,
        output_database=str(db_path),
    )

    print(f"[*] Opening binary: {binary_path}")
    print(f"[*] Database cache: {db_path}")
    print(f"[*] Export mode: {mode}")

    output_dir.mkdir(parents=True, exist_ok=True)
    
    is_rev = mode in ("rev", "all")
    is_pwn = mode in ("pwn", "all")

    with Database.open(str(binary_path), ida_options, save_on_close=False) as db:
        if is_rev:
            print("[*] Exporting types...")
            type_count = export_types(db, output_dir)
            print(f"    Exported {type_count} types")

        print("[*] Exporting functions...")
        total_funcs, decompiled, processed_segs = export_functions(db, output_dir, mode)
        print(f"    Decompiled {decompiled}/{total_funcs} functions")
        
        if is_rev:
            print("[*] Exporting global data...")
            data_count = export_global_data(db, output_dir, processed_segs)
            print(f"    Exported {data_count} data segments")

            print("[*] Exporting call graph...")
            cg_nodes = export_call_graph(db, output_dir)
            print(f"    Exported {cg_nodes} nodes in call graph")

            print("[*] Exporting disassembly...")
            asm_count, _ = export_disassembly(db, output_dir, processed_segs)
            print(f"    Exported {asm_count} functions to disasm/")

        if is_pwn:
            print("[*] Exporting PLT/GOT table...")
            plt_got_count = export_plt_got(db, output_dir)
            print(f"    Exported {plt_got_count} PLT/GOT entries")

            print("[*] Exporting vtables...")
            vtable_count = export_vtables(db, output_dir)
            print(f"    Exported {vtable_count} vtables")

        print("[*] Generating BASIC_INFO.md...")
        generate_readme(db, output_dir, binary_path)

        print(f"[+] Export complete: {output_dir}")
