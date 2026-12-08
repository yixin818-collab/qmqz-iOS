#!/usr/bin/env python3
"""Surgical ARM64 ELF patcher for lib/arm64-v8a/libil2cpp.so.

Uses GNU AArch64 binutils (aarch64-linux-gnu-as/ld/objdump) to assemble and
verify all ARM64 trampolines with exact signature assertions:

1. Verifies existing Husk startup bypass (<Start>d__22::MoveNext @ 0x7a3f0c).
2. Unlocks target FPS (default 60) in UnityEngine.Application::set_targetFrameRate
   via a safe no-throw trampoline (without calling stripped QualitySettings::set_vSyncCount).
3. Fixes ClassicPracticeMenu (mod menu) for iOS Husk:
   - Pure white high-contrast text & dark opaque button/panel backdrops
   - Readable ASCII font sizes (22 / 20)
   - Safe-area button coordinates clear of iPhone Dynamic Island/Notch & Husk bar
   - Bulletproof Touch/Click handler in ClassicPracticeMenu::Btn combining
     GUI.Button with direct Input.GetTouch (TouchPhase.Began) and
     Input.GetMouseButtonDown(0) fallback on Repaint + unified debounce.
4. Allows remote/public server connections (e.g. cloud test server IPv4):
   - LoginUI::IsLanIPv4 (0x7ea000): accept any canonical 4-octet IPv4
   - ConnectionObject::LocalGameAddress (0xb21278): accept any 4-byte IPv4
   - EditorLocalPlatform::RequireLoopbackHost (0x578944): immediate void `ret`
   - EditorLocalPlatform::RequireLocalUrl (0x578804): immediate void `ret`
"""

import argparse
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

# Verified static addresses in CA-3.3-ashell.apk libil2cpp.so (VA == file offset for < 0x1630000)
HUSK_BYPASS_VA = 0x7A3F0C
HUSK_BYPASS_INSN = 0x52800040  # mov w0, #0x2
ARM64_RET_INSN = 0xD65F03C0    # ret

IL2CPP_RESOLVE_ICALL_VA = 0x4F8B78
SET_TARGET_FPS_PATCH_VA = 0x10DEF04
CLASSIC_BTN_CALL_VA = 0x665C34
CLASSIC_BTN_VA = 0x665B94
MOD_BTN_CALL_VA = 0x666078
HS_BTN_CALL_VA = 0x666174
DRAWXYC_BOX_CALL_VA = 0x666A88
IS_LAN_IPV4_CHECK_VA = 0x7EA000
IS_LAN_IPV4_TRUE_VA = 0x7EA05C
REQUIRE_LOCAL_URL_VA = 0x578804
REQUIRE_LOOPBACK_HOST_VA = 0x578944
LOCAL_GAME_ADDR_CHECK_VA = 0xB21278
LOCAL_GAME_ADDR_TRUE_VA = 0xB21258

# Verified Unity ABI anchors in libil2cpp.so
INPUT_GET_TOUCH_SRET_VA = 0x1129378  # mov x19, x8
INPUT_GET_TOUCH_SIZE_VA = 0x11293BC  # mov w2, #0x44 (68 bytes)
TOUCH_GET_POS_VA = 0x1129118         # ldp s0, s1, [x0, #4]
TOUCH_GET_PHASE_VA = 0x1129130       # ldr w0, [x0, #36]

# Code cave inside PT_LOAD #0 (R E) existing 16 KiB page (0x162c000..0x1630000)
LOAD0_OLD_SIZE = 0x162EAC8
LOAD0_NEW_SIZE = 0x162F000
CAVE_VA = 0x162EB00
CAVE_MAX_SIZE = LOAD0_NEW_SIZE - CAVE_VA  # 0x500 (1280 bytes)

# 64 bytes of zero-initialized RW static state at tail of PT_LOAD #1 (.bss, same 16 KiB page)
LOAD1_VADDR = 0x1635998
LOAD1_OLD_MEMSZ = 0x3E9990
BSS_STATE_VA = LOAD1_VADDR + LOAD1_OLD_MEMSZ + 8  # 0x1a1f330 (16-byte aligned, past __bss_end__ 0x1a1f328)
BSS_STATE_SIZE = 0x40                             # [0x1a1f330, 0x1a1f370)
LOAD1_NEW_MEMSZ = (BSS_STATE_VA + BSS_STATE_SIZE) - LOAD1_VADDR  # 0x3E99D8 (end 0x1a1f370)
BSS_SH_ADDR = 0x17FF580
BSS_OLD_SH_SIZE = 0x21FDA8
BSS_NEW_SH_SIZE = (BSS_STATE_VA + BSS_STATE_SIZE) - BSS_SH_ADDR  # 0x21FDF0 (end 0x1a1f370)

SYMBOLS = {
    "ClassicPracticeMenu_Btn": 0x665B94,
    "Screen_get_width": 0x10EB40C,
    "Screen_get_height": 0x10EB434,
    "Time_get_realtimeSinceStartup": 0x10ED0D0,
    "Event_get_current": 0x1106D84,
    "Event_get_type": 0x1106DCC,
    "GUI_Box": 0x110EAF8,
    "GUI_Button": 0x110ECEC,
    "GUI_get_backgroundColor": 0x111459C,
    "GUI_set_backgroundColor": 0x1114660,
    "Input_get_mousePosition": 0x1127F34,
    "Input_GetMouseButtonDown": 0x1127F80,
    "Input_GetTouch": 0x1129368,
    "Input_get_touchCount": 0x1129614,
    "bss_state": BSS_STATE_VA,
}


def encode_b(pc: int, target: int, link: bool = False) -> int:
    diff = target - pc
    if diff % 4 != 0 or not (-0x8000000 <= diff < 0x8000000):
        raise ValueError(f"Branch out of range: 0x{pc:x} -> 0x{target:x}")
    imm26 = (diff >> 2) & 0x3FFFFFF
    return (0x94000000 if link else 0x14000000) | imm26


def encode_movz_w(rd: int, imm16: int, shift: int = 0) -> int:
    if shift not in (0, 16):
        raise ValueError("shift must be 0 or 16")
    hw = shift // 16
    return 0x52800000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def assemble_cave(target_fps: int):
    if not (1 <= target_fps <= 240):
        raise ValueError(f"target_fps out of sensible range (1..240): {target_fps}")

    asm_src = f"""
.text
.align 2

.global fps_trampoline
fps_trampoline:
    // Entered via `b fps_trampoline` from UnityEngine.Application::set_targetFrameRate+0x2c.
    // On entry: x1 = resolved Application::set_targetFrameRate icall,
    //           [sp] = saved x20, [sp, #16] = saved x19, [sp, #24] = saved x30.
    // Force target frame rate argument w0 = target_fps, restore callee-saved registers,
    // and jump directly to original set_targetFrameRate icall (no vSyncCount lookup, never throws).
    mov  w0, #{target_fps}
    ldp  x19, x30, [sp, #16]
    ldr  x20, [sp], #32
    cbz  x1, .Lfps_ret
    br   x1
.Lfps_ret:
    ret

.align 2
.global mod_btn_helper
mod_btn_helper:
    // Called from ClassicPracticeMenu::OnGUI instead of ClassicPracticeMenu::Btn
    // for the primary MOD / HIDE toggle button.
    // x0 = ClassicPracticeMenu* this, x1 = label string
    ldrb w8, [x0, #32]
    cbnz w8, .Lmod_expanded
    // Collapsed: large prominent MOD button in top-left safe area (128, 100, 132, 60)
    adr  x9, .Lrect_mod_collapsed
    ldp  s0, s1, [x9]
    ldp  s2, s3, [x9, #8]
    b    ClassicPracticeMenu_Btn
.Lmod_expanded:
    // Expanded: HIDE button placed right outside DrawXYC panel top-right (388, 16, 116, 40)
    // so DrawXYC's GUI::Box (x=110..380) never paints over it and row 0 (y=60) is clear.
    adr  x9, .Lrect_mod_expanded
    ldp  s0, s1, [x9]
    ldp  s2, s3, [x9, #8]
    b    ClassicPracticeMenu_Btn

.align 2
.global hs_btn_helper
hs_btn_helper:
    // Called from ClassicPracticeMenu::OnGUI for the quick Headshot button.
    // Hide when menu is expanded (panel already has Headshot at bottom).
    ldrb w8, [x0, #32]
    cbz  w8, .Lhs_collapsed
    mov  w0, #0
    ret
.Lhs_collapsed:
    // Placed neatly below MOD button in safe area (128, 172, 132, 54)
    adr  x9, .Lrect_hs_collapsed
    ldp  s0, s1, [x9]
    ldp  s2, s3, [x9, #8]
    b    ClassicPracticeMenu_Btn

.align 2
.global box_trampoline
box_trampoline:
    // Wraps DrawXYC's GUI::Box(Rect, string, GUIStyle) with dark opaque backdrop.
    sub  sp, sp, #0x60
    stp  d11, d10, [sp, #0x10]
    stp  d9,  d8,  [sp, #0x20]
    stp  x19, x20, [sp, #0x30]
    str  x30, [sp, #0x40]

    fmov s11, s0
    fmov s10, s1
    fmov s9,  s2
    fmov s8,  s3
    mov  x19, x0
    mov  x20, x1

    mov  x0, xzr
    bl   GUI_get_backgroundColor
    stp  s0, s1, [sp, #0x00]
    stp  s2, s3, [sp, #0x08]

    adr  x8, .Lcolor_panel_bg
    ldp  s0, s1, [x8]
    ldp  s2, s3, [x8, #8]
    mov  x0, xzr
    bl   GUI_set_backgroundColor

    fmov s0, s11
    fmov s1, s10
    fmov s2, s9
    fmov s3, s8
    mov  x0, x19
    mov  x1, x20
    mov  x2, xzr
    bl   GUI_Box

    ldp  s0, s1, [sp, #0x00]
    ldp  s2, s3, [sp, #0x08]
    mov  x0, xzr
    bl   GUI_set_backgroundColor

    ldr  x30, [sp, #0x40]
    ldp  x19, x20, [sp, #0x30]
    ldp  d9,  d8,  [sp, #0x20]
    ldp  d11, d10, [sp, #0x10]
    add  sp, sp, #0x60
    ret

.align 2
.global btn_trampoline
btn_trampoline:
    // Wraps UnityEngine.GUI::Button(Rect(s0..s3), string x0, GUIStyle x1, MethodInfo* x2)
    // inside ClassicPracticeMenu::Btn:
    // 1) Applies high-contrast dark button background color while drawing.
    // 2) Keeps standard GUI.Button click support AND adds direct Input.GetTouch
    //    (TouchPhase.Began) + Input.GetMouseButtonDown(0) hit-testing on Repaint
    //    with unified debounce & touch-lift suppression so tapping works reliably
    //    on iOS Husk without double-toggling.
    sub  sp, sp, #0xd0
    stp  d11, d10, [sp, #0x60]
    stp  d9,  d8,  [sp, #0x70]
    stp  d13, d12, [sp, #0x80]
    stp  x19, x20, [sp, #0x90]
    stp  x21, x22, [sp, #0xa0]
    stp  x23, x24, [sp, #0xb0]
    stp  x25, x30, [sp, #0xc0]

    fmov s11, s0          // rect.x
    fmov s10, s1          // rect.y
    fmov s9,  s2          // rect.w
    fmov s8,  s3          // rect.h
    mov  x19, x0          // label
    mov  x20, x1          // style

    // Save old backgroundColor and apply dark high-contrast button color
    mov  x0, xzr
    bl   GUI_get_backgroundColor
    stp  s0, s1, [sp, #0x50]
    stp  s2, s3, [sp, #0x58]

    adr  x8, .Lcolor_btn_bg
    ldp  s0, s1, [x8]
    ldp  s2, s3, [x8, #8]
    mov  x0, xzr
    bl   GUI_set_backgroundColor

    // Call real UnityEngine.GUI::Button(Rect, string, GUIStyle)
    fmov s0, s11
    fmov s1, s10
    fmov s2, s9
    fmov s3, s8
    mov  x0, x19
    mov  x1, x20
    mov  x2, xzr
    bl   GUI_Button
    and  w21, w0, #1

    // Restore old backgroundColor
    ldp  s0, s1, [sp, #0x50]
    ldp  s2, s3, [sp, #0x58]
    mov  x0, xzr
    bl   GUI_set_backgroundColor

    // x22 = &bss_state ([+0]=lastClickTime, [+4]=lastTouchTime)
    adrp x22, bss_state
    add  x22, x22, :lo12:bss_state

    // s13 = Time.realtimeSinceStartup
    mov  x0, xzr
    bl   Time_get_realtimeSinceStartup
    fmov s13, s0

    // If GUI.Button itself returned true:
    // suppress if touch was active within 0.5s or click debounce < 0.25s
    cbz  w21, .Lcheck_repaint
    ldr  s1, [x22, #4]
    fsub s2, s13, s1
    fmov s3, #0.5
    fcmp s2, s3
    b.lt .Lret_zero
    ldr  s1, [x22, #0]
    fsub s2, s13, s1
    fmov s3, #0.25
    fcmp s2, s3
    b.lt .Lret_zero
    str  s13, [x22, #0]
    b    .Lret_one

.Lcheck_repaint:
    // Only evaluate direct Input fallback on EventType.Repaint (7)
    mov  x0, xzr
    bl   Event_get_current
    cbz  x0, .Lret_zero
    mov  x1, xzr
    bl   Event_get_type
    cmp  w0, #7
    b.ne .Lret_zero

    // Query touchCount
    mov  x0, xzr
    bl   Input_get_touchCount
    mov  w23, w0
    cmp  w23, #0
    b.le .Lcheck_mouse

    // Active touch present: record lastTouchTime so GUI.Button MouseUp won't double-fire
    str  s13, [x22, #4]

    // Click debounce: ignore if last click was < 0.25s ago
    ldr  s1, [x22, #0]
    fsub s2, s13, s1
    fmov s3, #0.25
    fcmp s2, s3
    b.lt .Lret_zero

    // Compute virtual scale = min(Screen.height / 850.0, Screen.width / 1180.0)
    mov  x0, xzr
    bl   Screen_get_height
    mov  w24, w0
    mov  x0, xzr
    bl   Screen_get_width
    scvtf s0, w24
    scvtf s1, w0
    adr  x8, .Lvirt_dims
    ldp  s2, s3, [x8]
    fdiv s0, s0, s2
    fdiv s1, s1, s3
    fmin s12, s0, s1
    fcmp s12, #0.0
    b.le .Lret_zero

    // Iterate touches (clamped to 10)
    cmp  w23, #10
    mov  w8, #10
    csel w23, w8, w23, gt
    mov  w25, #0
.Ltouch_loop:
    cmp  w25, w23
    b.ge .Lret_zero
    mov  w0, w25
    mov  x8, sp           // hidden sret pointer for 68-byte UnityEngine.Touch
    mov  x1, xzr
    bl   Input_GetTouch
    ldr  w0, [sp, #36]    // Touch.m_Phase (0 == TouchPhase.Began)
    cbnz w0, .Lnext_touch

    ldp  s0, s1, [sp, #4] // Touch.m_Position (x, y; bottom-left origin)
    fdiv s0, s0, s12      // gx = tx / scale
    scvtf s2, w24
    fsub s1, s2, s1
    fdiv s1, s1, s12      // gy = (screenH - ty) / scale

    fcmp s0, s11
    b.lt .Lnext_touch
    fadd s2, s11, s9
    fcmp s0, s2
    b.gt .Lnext_touch
    fcmp s1, s10
    b.lt .Lnext_touch
    fadd s2, s10, s8
    fcmp s1, s2
    b.gt .Lnext_touch

    str  s13, [x22, #0]
    b    .Lret_one

.Lnext_touch:
    add  w25, w25, #1
    b    .Ltouch_loop

.Lcheck_mouse:
    // Mouse/pointer fallback when touchCount == 0
    ldr  s1, [x22, #4]
    fsub s2, s13, s1
    fmov s3, #0.5
    fcmp s2, s3
    b.lt .Lret_zero
    ldr  s1, [x22, #0]
    fsub s2, s13, s1
    fmov s3, #0.25
    fcmp s2, s3
    b.lt .Lret_zero

    mov  w0, #0
    mov  x1, xzr
    bl   Input_GetMouseButtonDown
    tbz  w0, #0, .Lret_zero

    mov  x0, xzr
    bl   Screen_get_height
    mov  w24, w0
    mov  x0, xzr
    bl   Screen_get_width
    scvtf s0, w24
    scvtf s1, w0
    adr  x8, .Lvirt_dims
    ldp  s2, s3, [x8]
    fdiv s0, s0, s2
    fdiv s1, s1, s3
    fmin s12, s0, s1
    fcmp s12, #0.0
    b.le .Lret_zero

    mov  x0, xzr
    bl   Input_get_mousePosition
    fdiv s0, s0, s12
    scvtf s2, w24
    fsub s1, s2, s1
    fdiv s1, s1, s12

    fcmp s0, s11
    b.lt .Lret_zero
    fadd s2, s11, s9
    fcmp s0, s2
    b.gt .Lret_zero
    fcmp s1, s10
    b.lt .Lret_zero
    fadd s2, s10, s8
    fcmp s1, s2
    b.gt .Lret_zero

    str  s13, [x22, #0]
    b    .Lret_one

.Lret_one:
    mov  w0, #1
    b    .Lepilogue
.Lret_zero:
    mov  w0, #0
.Lepilogue:
    ldp  x25, x30, [sp, #0xc0]
    ldp  x23, x24, [sp, #0xb0]
    ldp  x21, x22, [sp, #0xa0]
    ldp  x19, x20, [sp, #0x90]
    ldp  d13, d12, [sp, #0x80]
    ldp  d9,  d8,  [sp, #0x70]
    ldp  d11, d10, [sp, #0x60]
    add  sp, sp, #0xd0
    ret

.align 2
.global cave_data_start
cave_data_start:
.Lrect_mod_collapsed:
    .float 128.0, 100.0, 132.0, 60.0
.Lrect_mod_expanded:
    .float 388.0, 16.0, 116.0, 40.0
.Lrect_hs_collapsed:
    .float 128.0, 172.0, 132.0, 54.0
.Lcolor_panel_bg:
    .float 0.08, 0.10, 0.14, 1.0
.Lcolor_btn_bg:
    .float 0.12, 0.16, 0.24, 1.0
.Lvirt_dims:
    .float 850.0, 1180.0
.align 2
"""

    with tempfile.TemporaryDirectory(prefix="cf_asm_") as tmp_s:
        tmp = Path(tmp_s)
        s_file = tmp / "cave.s"
        o_file = tmp / "cave.o"
        elf_file = tmp / "cave.elf"
        bin_file = tmp / "cave.bin"
        s_file.write_text(asm_src, encoding="utf-8")

        subprocess.run(["aarch64-linux-gnu-as", "-o", str(o_file), str(s_file)], check=True)

        ld_cmd = [
            "aarch64-linux-gnu-ld",
            f"-Ttext=0x{CAVE_VA:x}",
            "-e",
            "fps_trampoline",
            "-o",
            str(elf_file),
            str(o_file),
        ]
        for sym, addr in SYMBOLS.items():
            ld_cmd.append(f"--defsym={sym}=0x{addr:x}")
        subprocess.run(ld_cmd, check=True)

        # Extract exact symbol VAs from linked ELF
        nm_out = subprocess.check_output(["aarch64-linux-gnu-nm", str(elf_file)], text=True)
        exports = {}
        for line in nm_out.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[1] == "T":
                exports[parts[2]] = int(parts[0], 16)

        cave_dis = subprocess.check_output(
            ["aarch64-linux-gnu-objdump", "-d", str(elf_file)],
            text=True,
        )

        subprocess.run(
            ["aarch64-linux-gnu-objcopy", "-O", "binary", "-j", ".text", str(elf_file), str(bin_file)],
            check=True,
        )
        cave_bytes = bin_file.read_bytes()
        if len(cave_bytes) > CAVE_MAX_SIZE:
            raise RuntimeError(f"Code cave overflow: {len(cave_bytes)} > {CAVE_MAX_SIZE}")

    return cave_bytes, exports, cave_dis


def disasm_range(so_path: Path, start_va: int, end_va: int) -> str:
    return subprocess.check_output(
        [
            "aarch64-linux-gnu-objdump",
            "-d",
            f"--start-address=0x{start_va:x}",
            f"--stop-address=0x{end_va:x}",
            str(so_path),
        ],
        text=True,
    )


def patch_u32(buf: bytearray, va: int, expected: int, new_val: int, desc: str) -> None:
    cur = struct.unpack_from("<I", buf, va)[0]
    if cur != expected:
        raise AssertionError(
            f"Signature mismatch at 0x{va:x} ({desc}): got 0x{cur:08x}, expected 0x{expected:08x}"
        )
    struct.pack_into("<I", buf, va, new_val)


def update_elf_phdrs(buf: bytearray) -> None:
    if buf[:4] != b"\x7fELF" or buf[4] != 2 or buf[5] != 1:
        raise ValueError("Not a 64-bit little-endian ELF")
    e_phoff = struct.unpack_from("<Q", buf, 32)[0]
    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", buf, 54)
    e_shentsize, e_shnum = struct.unpack_from("<HH", buf, 58)

    load0_done = False
    load1_done = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
            struct.unpack_from("<IIQQQQQQ", buf, off)
        )
        if p_type != 1:  # PT_LOAD
            continue
        if p_offset == 0 and p_vaddr == 0 and p_filesz == LOAD0_OLD_SIZE and p_memsz == LOAD0_OLD_SIZE:
            struct.pack_into("<QQ", buf, off + 32, LOAD0_NEW_SIZE, LOAD0_NEW_SIZE)
            load0_done = True
        elif p_vaddr == LOAD1_VADDR and p_memsz == LOAD1_OLD_MEMSZ:
            struct.pack_into("<Q", buf, off + 40, LOAD1_NEW_MEMSZ)
            load1_done = True

    if not load0_done or not load1_done:
        raise AssertionError(f"Expected PT_LOAD layout not found (load0={load0_done}, load1={load1_done})")

    # Keep .bss section header sh_size consistent with expanded PT_LOAD #1 p_memsz
    bss_sh_done = False
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from("<I", buf, off + 4)[0]
        sh_addr = struct.unpack_from("<Q", buf, off + 16)[0]
        sh_size = struct.unpack_from("<Q", buf, off + 32)[0]
        if sh_type == 8 and sh_addr == BSS_SH_ADDR and sh_size == BSS_OLD_SH_SIZE:  # SHT_NOBITS (.bss)
            struct.pack_into("<Q", buf, off + 32, BSS_NEW_SH_SIZE)
            bss_sh_done = True
            break
    if not bss_sh_done:
        raise AssertionError("Expected .bss SHT_NOBITS section header not found")


def verify_husk_and_abi_safety(buf: bytearray, exports: dict, cave_dis: str) -> None:
    """Build-time hard assertions for Husk ARM64 rewriter, ABI, exception, and BSS safety."""
    # Parse final PT_LOAD segments & .bss section from patched ELF buffer
    e_phoff = struct.unpack_from("<Q", buf, 32)[0]
    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", buf, 54)
    e_shentsize, e_shnum = struct.unpack_from("<HH", buf, 58)

    pt_loads = []
    rw_load = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", buf, off)
        if p_type == 1:
            pt_loads.append((p_vaddr, p_vaddr + p_memsz, p_flags))
            if p_vaddr == LOAD1_VADDR:
                rw_load = (p_vaddr, p_vaddr + p_memsz, p_flags)

    # Assertion 1 (Husk rewriter safety): scan entire extended code cave [0x162eac8, 0x162f000)
    data_start = exports["cave_data_start"]
    if not (CAVE_VA < data_start <= LOAD0_NEW_SIZE):
        raise AssertionError(f"Invalid cave_data_start: 0x{data_start:x}")

    # 1a. No x18/w18 register usage anywhere in assembled cave instructions
    for line in cave_dis.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+[0-9a-f]{8}\s+(.*)$", line)
        if not m:
            continue
        va = int(m.group(1), 16)
        if va >= data_start:
            continue
        insn_text = re.sub(r"<[^>]*>|//.*", "", m.group(2))
        if re.search(r"\b[xw]18\b", insn_text):
            raise AssertionError(f"Forbidden x18/w18 register used in code cave @ 0x{va:x}: {line.strip()}")

    # 1b. Scan every 32-bit word in [LOAD0_OLD_SIZE, LOAD0_NEW_SIZE) for ADRP / MRS TPIDR_EL0
    adrp_count = 0
    for va in range(LOAD0_OLD_SIZE, LOAD0_NEW_SIZE, 4):
        w = struct.unpack_from("<I", buf, va)[0]
        if (w & 0xFFFFFFE0) == 0xD53BD040:
            raise AssertionError(f"Forbidden MRS TPIDR_EL0 encoding 0x{w:08x} in code cave @ 0x{va:x}")
        if (w & 0x9F000000) == 0x90000000:  # ADRP
            if not (CAVE_VA <= va < data_start):
                raise AssertionError(
                    f"False-positive ADRP encoding 0x{w:08x} in non-code/data-pool region @ 0x{va:x}"
                )
            immlo = (w >> 29) & 0x3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            target_page = (va & ~0xFFF) + (imm << 12)
            in_load = any((s & ~0xFFF) <= target_page < ((e + 0xFFF) & ~0xFFF) for s, e, _ in pt_loads)
            if not in_load:
                raise AssertionError(
                    f"ADRP @ 0x{va:x} targets invalid page 0x{target_page:x} outside PT_LOAD segments"
                )
            adrp_count += 1

    # Assertion 2 (ABI & exception safety):
    # 2a. Verify Unity Input.GetTouch(int) sret ABI & UnityEngine.Touch struct offsets in libil2cpp.so
    abi_checks = (
        (INPUT_GET_TOUCH_SRET_VA, 0xAA0803F3, "Input_GetTouch mov x19, x8 (sret)"),
        (INPUT_GET_TOUCH_SIZE_VA, 0x52800882, "Input_GetTouch mov w2, #0x44 (68B Touch)"),
        (TOUCH_GET_POS_VA, 0x2D408400, "Touch::get_position ldp s0, s1, [x0, #4]"),
        (TOUCH_GET_PHASE_VA, 0xB9402400, "Touch::get_phase ldr w0, [x0, #36]"),
    )
    for va, exp, desc in abi_checks:
        got = struct.unpack_from("<I", buf, va)[0]
        if got != exp:
            raise AssertionError(f"Unity ABI check failed @ 0x{va:x} ({desc}): got 0x{got:08x}, expected 0x{exp:08x}")

    # 2b. Zero calls to il2cpp_resolve_icall anywhere in cave code; Event_get_current must be followed by cbz x0
    event_cur_checked = False
    for va in range(CAVE_VA, data_start, 4):
        w = struct.unpack_from("<I", buf, va)[0]
        if (w & 0x7C000000) == 0x14000000:  # B / BL
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            target = va + (imm << 2)
            if target == IL2CPP_RESOLVE_ICALL_VA:
                raise AssertionError(f"Forbidden call to il2cpp_resolve_icall in code cave @ 0x{va:x}")
            if target == SYMBOLS["Event_get_current"]:
                nxt = struct.unpack_from("<I", buf, va + 4)[0]
                if (nxt & 0xFF00001F) != 0xB4000000:  # cbz x0, <label>
                    raise AssertionError(f"Missing cbz x0 NULL check after Event_get_current @ 0x{va:x}")
                event_cur_checked = True
    if not event_cur_checked:
        raise AssertionError("Expected Event_get_current call with NULL guard in btn_trampoline not found")

    # Assertion 3 (Static debounce region 0x1a1f330..0x1a1f370 memory boundary safety)
    orig_rw_end = LOAD1_VADDR + LOAD1_OLD_MEMSZ
    state_end = BSS_STATE_VA + BSS_STATE_SIZE
    if rw_load is None:
        raise AssertionError("RW PT_LOAD #1 segment missing")
    rw_start, rw_end, rw_flags = rw_load
    if (rw_flags & 0x6) != 0x6:  # PF_R | PF_W
        raise AssertionError(f"PT_LOAD #1 is not RW: flags=0x{rw_flags:x}")
    if BSS_STATE_VA < orig_rw_end or (BSS_STATE_VA % 16) != 0:
        raise AssertionError(f"BSS_STATE_VA 0x{BSS_STATE_VA:x} overlaps original .bss (end 0x{orig_rw_end:x}) or unaligned")
    if not (rw_start <= BSS_STATE_VA and state_end <= rw_end):
        raise AssertionError(
            f"BSS state [0x{BSS_STATE_VA:x}, 0x{state_end:x}) out of PT_LOAD #1 [0x{rw_start:x}, 0x{rw_end:x})"
        )
    if ((orig_rw_end - 1) >> 14) != ((state_end - 1) >> 14):
        raise AssertionError(f"BSS state crosses 16 KiB page boundary: 0x{orig_rw_end:x} -> 0x{state_end:x}")

    bss_verified = False
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from("<I", buf, off + 4)[0]
        sh_addr = struct.unpack_from("<Q", buf, off + 16)[0]
        sh_size = struct.unpack_from("<Q", buf, off + 32)[0]
        if sh_type == 8 and sh_addr == BSS_SH_ADDR:
            if not (sh_addr <= BSS_STATE_VA and state_end <= sh_addr + sh_size):
                raise AssertionError(
                    f"BSS state [0x{BSS_STATE_VA:x}, 0x{state_end:x}) out of .bss [0x{sh_addr:x}, 0x{sh_addr+sh_size:x})"
                )
            bss_verified = True
            break
    if not bss_verified:
        raise AssertionError(".bss section boundary verification failed")

    print(
        f"[il2cpp] Husk/ABI/BSS hard assertions PASS: "
        f"0 x18, 0 TPIDR_EL0, {adrp_count} valid ADRP (0 in data pool), "
        f"0 il2cpp_resolve_icall, Touch ABI & Event NULL check OK, "
        f"BSS [0x{BSS_STATE_VA:x}, 0x{state_end:x}) within PT_LOAD #1 [0x{rw_start:x}, 0x{rw_end:x})."
    )


def patch_il2cpp(in_path: Path, out_path: Path, target_fps: int) -> None:
    raw = bytearray(in_path.read_bytes())

    # 1. Verify existing Husk startup bypass is intact
    husk_cur = struct.unpack_from("<I", raw, HUSK_BYPASS_VA)[0]
    if husk_cur != HUSK_BYPASS_INSN:
        raise AssertionError(
            f"Existing Husk startup patch missing at 0x{HUSK_BYPASS_VA:x}: got 0x{husk_cur:08x}"
        )

    # 2. Verify code cave area is clean zero padding
    if any(b != 0 for b in raw[LOAD0_OLD_SIZE:LOAD0_NEW_SIZE]):
        raise AssertionError(f"Non-zero bytes in code cave 0x{LOAD0_OLD_SIZE:x}..0x{LOAD0_NEW_SIZE:x}")

    # Capture BEFORE disassembly of key patched sites
    before_fps = disasm_range(in_path, 0x10DEED8, 0x10DEF14)
    before_btn = disasm_range(in_path, 0x665C20, 0x665C40)
    before_ongui = disasm_range(in_path, 0x666020, 0x666084)
    before_req_loopback = disasm_range(in_path, REQUIRE_LOOPBACK_HOST_VA, REQUIRE_LOOPBACK_HOST_VA + 0x10)
    before_req_local_url = disasm_range(in_path, REQUIRE_LOCAL_URL_VA, REQUIRE_LOCAL_URL_VA + 0x10)
    before_local_game_addr = disasm_range(in_path, LOCAL_GAME_ADDR_CHECK_VA - 0x8, LOCAL_GAME_ADDR_CHECK_VA + 0x10)

    # 3. Assemble trampolines
    cave_bytes, exports, cave_dis = assemble_cave(target_fps)
    for req in (
        "fps_trampoline",
        "mod_btn_helper",
        "hs_btn_helper",
        "box_trampoline",
        "btn_trampoline",
        "cave_data_start",
    ):
        if req not in exports:
            raise RuntimeError(f"Missing trampoline symbol: {req}")

    # 4. Write code cave and expand PT_LOAD / .bss headers
    raw[CAVE_VA : CAVE_VA + len(cave_bytes)] = cave_bytes
    update_elf_phdrs(raw)

    # 5. Apply verified instruction patches
    # Task 2: FPS unlock (safe no-throw trampoline, no vSyncCount lookup)
    patch_u32(
        raw,
        SET_TARGET_FPS_PATCH_VA,
        0x2A1303E0,  # mov w0, w19
        encode_b(SET_TARGET_FPS_PATCH_VA, exports["fps_trampoline"], link=False),
        "Application::set_targetFrameRate -> fps_trampoline",
    )

    # Task 3A: Readable ASCII font sizes & high-contrast pure white text
    patch_u32(raw, 0x665D84, 0x528003C1, encode_movz_w(1, 22), "OnGUI button.fontSize 30->22")
    patch_u32(raw, 0x665DE4, 0x52800341, encode_movz_w(1, 20), "OnGUI label.fontSize 26->20")
    patch_u32(raw, 0x665EE4, 0x528003C1, encode_movz_w(1, 22), "OnGUI box.fontSize 30->22")
    patch_u32(raw, 0x666024, 0x1E2703E0, 0x1E2E1000, "OnGUI contentColor.r 0->1.0 (white)")
    patch_u32(raw, 0x666A30, 0x1E2703E0, 0x1E2E1000, "DrawXYC contentColor.r 0->1.0 (white)")
    patch_u32(raw, 0x666A34, 0x1E2703E2, 0x1E2E1002, "DrawXYC contentColor.b 0->1.0 (white)")

    # Task 3B: Safe-area coordinates for MOD/HIDE, TrackTP, Headshot, Ammo+
    patch_u32(
        raw,
        MOD_BTN_CALL_VA,
        encode_b(MOD_BTN_CALL_VA, CLASSIC_BTN_VA, link=True),
        encode_b(MOD_BTN_CALL_VA, exports["mod_btn_helper"], link=True),
        "OnGUI MOD/HIDE button -> mod_btn_helper",
    )
    patch_u32(raw, 0x6660D4, 0x52B86908, encode_movz_w(8, 0xC38C, 16), "TrackTP x offset -200 -> -280")
    patch_u32(raw, 0x6660E8, 0x52A86909, encode_movz_w(9, 0x4320, 16), "TrackTP width 200 -> 160")
    patch_u32(
        raw,
        HS_BTN_CALL_VA,
        encode_b(HS_BTN_CALL_VA, CLASSIC_BTN_VA, link=True),
        encode_b(HS_BTN_CALL_VA, exports["hs_btn_helper"], link=True),
        "OnGUI Headshot button -> hs_btn_helper",
    )
    patch_u32(raw, 0x666194, 0x52B860C8, encode_movz_w(8, 0xC38C, 16), "Ammo+ x offset -134 -> -280")
    patch_u32(raw, 0x6661A4, 0x52A860C9, encode_movz_w(9, 0x4320, 16), "Ammo+ width 134 -> 160")

    # Task 3C: Dark opaque panel backdrop
    patch_u32(
        raw,
        DRAWXYC_BOX_CALL_VA,
        encode_b(DRAWXYC_BOX_CALL_VA, SYMBOLS["GUI_Box"], link=True),
        encode_b(DRAWXYC_BOX_CALL_VA, exports["box_trampoline"], link=True),
        "DrawXYC GUI::Box -> box_trampoline",
    )

    # Task 3D: Bulletproof Touch + Mouse + GUI.Button handler in ClassicPracticeMenu::Btn
    patch_u32(
        raw,
        CLASSIC_BTN_CALL_VA,
        encode_b(CLASSIC_BTN_CALL_VA, SYMBOLS["GUI_Button"], link=True),
        encode_b(CLASSIC_BTN_CALL_VA, exports["btn_trampoline"], link=True),
        "ClassicPracticeMenu::Btn GUI::Button -> btn_trampoline",
    )

    # Task 4: Allow remote/public IPv4 game & room server connections (bypass dev-only loopback/LAN guards)
    patch_u32(
        raw,
        IS_LAN_IPV4_CHECK_VA,
        0x39408269,  # ldrb w9, [x19, #32]
        encode_b(IS_LAN_IPV4_CHECK_VA, IS_LAN_IPV4_TRUE_VA, link=False),
        "LoginUI::IsLanIPv4 allow valid public IPv4",
    )
    patch_u32(
        raw,
        LOCAL_GAME_ADDR_CHECK_VA,
        0x39408268,  # ldrb w8, [x19, #32]
        encode_b(LOCAL_GAME_ADDR_CHECK_VA, LOCAL_GAME_ADDR_TRUE_VA, link=False),
        "ConnectionObject::LocalGameAddress allow valid public IPv4",
    )
    patch_u32(
        raw,
        REQUIRE_LOOPBACK_HOST_VA,
        0xD100C3FF,  # sub sp, sp, #0x30
        ARM64_RET_INSN,
        "EditorLocalPlatform::RequireLoopbackHost early void return",
    )
    patch_u32(
        raw,
        REQUIRE_LOCAL_URL_VA,
        0xA9BE53F5,  # stp x21, x20, [sp, #-32]!
        ARM64_RET_INSN,
        "EditorLocalPlatform::RequireLocalUrl early void return",
    )

    # 6. Run build-time Husk rewriter, ABI, exception, and BSS boundary hard assertions
    verify_husk_and_abi_safety(raw, exports, cave_dis)

    out_path.write_bytes(raw)

    # 7. Verify output disassembly and print before/after logs
    after_fps = disasm_range(out_path, 0x10DEED8, 0x10DEF14)
    after_btn = disasm_range(out_path, 0x665C20, 0x665C40)
    after_ongui = disasm_range(out_path, 0x666020, 0x666084)
    after_req_loopback = disasm_range(out_path, REQUIRE_LOOPBACK_HOST_VA, REQUIRE_LOOPBACK_HOST_VA + 0x10)
    after_req_local_url = disasm_range(out_path, REQUIRE_LOCAL_URL_VA, REQUIRE_LOCAL_URL_VA + 0x10)
    after_local_game_addr = disasm_range(out_path, LOCAL_GAME_ADDR_CHECK_VA - 0x8, LOCAL_GAME_ADDR_CHECK_VA + 0x10)
    cave_end = CAVE_VA + len(cave_bytes)
    print("[il2cpp] Patched libil2cpp.so successfully:")
    print(f"  Preserved Husk startup bypass @ 0x{HUSK_BYPASS_VA:x}: mov w0, #0x2 (0x{HUSK_BYPASS_INSN:08x})")
    print(
        f"  Remote server bypasses: RequireLoopbackHost@0x{REQUIRE_LOOPBACK_HOST_VA:x} (ret), "
        f"RequireLocalUrl@0x{REQUIRE_LOCAL_URL_VA:x} (ret), "
        f"LocalGameAddress@0x{LOCAL_GAME_ADDR_CHECK_VA:x} (b 0x{LOCAL_GAME_ADDR_TRUE_VA:x}), "
        f"IsLanIPv4@0x{IS_LAN_IPV4_CHECK_VA:x} (b 0x{IS_LAN_IPV4_TRUE_VA:x})"
    )
    print(
        f"  Code cave @ 0x{CAVE_VA:x}..0x{cave_end:x} ({len(cave_bytes)} bytes), "
        f"BSS state @ 0x{BSS_STATE_VA:x}..0x{BSS_STATE_VA + BSS_STATE_SIZE:x}"
    )
    trampolines = ("fps_trampoline", "mod_btn_helper", "hs_btn_helper", "box_trampoline", "btn_trampoline")
    for k in trampolines:
        print(f"    {k}: 0x{exports[k]:x}")

    print("\n--- BEFORE: EditorLocalPlatform::RequireLoopbackHost (0x578944) ---")
    print(before_req_loopback.strip())
    print("\n--- AFTER: EditorLocalPlatform::RequireLoopbackHost (0x578944) ---")
    print(after_req_loopback.strip())
    print("\n--- BEFORE: EditorLocalPlatform::RequireLocalUrl (0x578804) ---")
    print(before_req_local_url.strip())
    print("\n--- AFTER: EditorLocalPlatform::RequireLocalUrl (0x578804) ---")
    print(after_req_local_url.strip())
    print("\n--- BEFORE: ConnectionObject::LocalGameAddress IPv4 check (0xb21270) ---")
    print(before_local_game_addr.strip())
    print("\n--- AFTER: ConnectionObject::LocalGameAddress IPv4 check (0xb21270) ---")
    print(after_local_game_addr.strip())
    print("\n--- BEFORE: UnityEngine.Application::set_targetFrameRate (0x10deed8) ---")
    print(before_fps.strip())
    print("\n--- AFTER: UnityEngine.Application::set_targetFrameRate (0x10deed8) ---")
    print(after_fps.strip())
    print("\n--- BEFORE: ClassicPracticeMenu::Btn call site (0x665c20) ---")
    print(before_btn.strip())
    print("\n--- AFTER: ClassicPracticeMenu::Btn call site (0x665c20) ---")
    print(after_btn.strip())
    print("\n--- BEFORE: ClassicPracticeMenu::OnGUI MOD toggle (0x666020) ---")
    print(before_ongui.strip())
    print("\n--- AFTER: ClassicPracticeMenu::OnGUI MOD toggle (0x666020) ---")
    print(after_ongui.strip())
    print("\n--- ASSEMBLED CODE CAVE TRAMPOLINES (0x162eb00) ---")
    print(cave_dis.strip())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--target-fps", required=True, type=int)
    args = ap.parse_args()
    patch_il2cpp(args.input, args.output, args.target_fps)


if __name__ == "__main__":
    main()
