//! `librcheat_preload.so`: loaded into a game's processes by `rcheat --allow-attach`
//! (through `LD_PRELOAD`), it marks each process as attachable by the user's own
//! programs, the same thing Wine does for every Proton game.
//!
//! Linux's default protection (`kernel.yama.ptrace_scope = 1`) only lets a program
//! read another program's memory if it started it, or if that program opted in
//! with `PR_SET_PTRACER`. This library makes that opt-in for the game only, so
//! RCheat needs no `setcap`, no `sudo` and no system-wide setting. The normal
//! same-user rule still applies: other users' and root processes stay protected.

#[used]
#[link_section = ".init_array"]
static INIT: extern "C" fn() = allow_attach;

extern "C" fn allow_attach() {
    // SAFETY: prctl with these arguments only changes this process's Yama exception.
    unsafe {
        libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);
    }
}
