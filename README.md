# RCheat

A Cheat Engine-style memory scanner/editor for Linux (Kubuntu/KDE, X11 or Wayland), written in Rust with egui.

## Build & run

    cargo build --release
    ./target/release/rcheat              # opens the process picker
    ./target/release/rcheat --pid 1234   # attach on start
    ./target/release/rcheat --list       # print detected processes / Steam games

## Steam launch option (native Linux games)

Games running under **Proton** need nothing: RCheat can read them as they are.

**Native Linux** games need this launch option once, so RCheat can attach without sudo:

1. In Steam, right-click the game → **Properties** → **General**.
2. Paste this into **Launch options**:

   ```
   ~/projects/cheat_engine_linux/target/release/rcheat --allow-attach %command%
   ```

3. Start (or restart) the game, then attach to it from RCheat.

If the game already has launch options, keep them and put this line in front of `%command%`
(for example `~/projects/cheat_engine_linux/target/release/rcheat --allow-attach gamemoderun %command%`).
To undo, clear the line.

Not sure which kind a game is? If it's set to use Proton under **Properties → Compatibility**,
or its files end in `.exe`, it's a Proton game and needs nothing.

How it works: the launch option loads `librcheat_preload.so` (built next to `rcheat`) into the game,
which marks only the game's processes as attachable by your own programs, the way Wine does
for every Proton game. Nothing else on the system changes.

## Permissions and safety

Safety rules built into RCheat:

- It only attaches to processes owned by you. Root, system and other users' processes are refused,
  even if the binary was given `CAP_SYS_PTRACE`.
- It refuses to run as root.
- If the binary has `CAP_SYS_PTRACE` (from `setcap`), the title bar shows a warning.
  `setcap` is not recommended; remove it with `sudo setcap -r target/release/rcheat`.

If a game can't use the launch option, the last resort is `sudo sysctl kernel.yama.ptrace_scope=0`,
which lasts until reboot and only opens up your own processes.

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
- Save/load cheat tables: RCheat's JSON, and Cheat Engine **.CT** tables (entries, groups, pointers,
  drop-down lists, hotkeys), opened from the table dialog or the command line (`rcheat table.CT`)
- **Table bases**: many .CT entries start from an object a Cheat Engine script would capture, like
  `[pHeroController]+250`. RCheat finds that object by reading memory instead: type a few values you can
  see in the game (health, currency…) and it walks the table's pointer path backwards to the object.
  After that the entries work as usual (edit, freeze, hotkeys). Auto Assembler scripts are not run:
  they change the game's code.

Tests: `cargo test` (includes scanning, writing, pointer scanning and watchpoints against real child processes); live read-only scan of a process: `RCHEAT_PID=1234 cargo test --release live -- --ignored --nocapture`.

Use it on single-player games. Online games with anti-cheat can ban you.
