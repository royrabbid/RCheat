# RCheat

A Cheat Engine-style memory scanner/editor for Linux (Kubuntu/KDE, X11 or Wayland), written in Rust with egui.

## Build & run

    cargo build --release
    ./target/release/rcheat              # opens the process picker
    ./target/release/rcheat --pid 1234   # attach on start
    ./target/release/rcheat --list       # print detected processes / Steam games

Steam games running under Proton can be read without extra permissions (Wine allows it).
Native Linux games need ptrace permission once:

    sudo setcap cap_sys_ptrace=eip ./target/release/rcheat   # redo after each rebuild

## Features

- Process picker with a **Steam games** tab (SteamAppId + appmanifest names, Proton helpers hidden, ★ = main game process)
- First/Next/Undo scan: exact, bigger, smaller, between, unknown initial value, increased/decreased (by), changed/unchanged
- Types: Byte, 2/4/8 Bytes, Float, Double, String, Array of byte (`48 8B ?? 05`)
- Multi-threaded scanning, fast-scan alignment, writable/executable filters, address range
- Results: Ctrl/Shift multi-select, add many to the address list at once
- Address list: descriptions, freeze (Active), edit values, `module+offset` and pointer paths `[[game.exe+10]+8]+4`
- **Global hotkeys** per entry (toggle freeze, set value, increase/decrease by) that work while the game has focus (X11/XWayland)
- **Pointer scanner** (Tools → Pointer scanner, or right-click an address): finds static pointer paths, rescan after a restart
- **Find out what writes to / accesses this address** (hardware watchpoints via ptrace), with registers,
  "Replace with code that does nothing" (NOP) and restore
- Memory viewer: hex view with data inspector and byte patching, plus a **disassembler** tab
- Save/load cheat tables (JSON)

Tests: `cargo test` (includes scanning, writing, pointer scanning and watchpoints against real child processes); live read-only scan of a process: `RCHEAT_PID=1234 cargo test --release live -- --ignored --nocapture`.

Use it on single-player games. Online games with anti-cheat can ban you.
