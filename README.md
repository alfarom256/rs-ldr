# rs-ldr

Hash-based dynamic WinAPI resolution for Rust. No import table, no visible
strings, no kernel32 dependency for loading.

- **PEB walk** finds loaded modules by hashed name.
- **Export directory parser** resolves exports by hashed name or ordinal;
  forwarded exports followed transparently.
- **`DynApi::load()`** widens an ASCII name and calls `ntdll!LdrLoadDll` —
  no kernel32 needed.
- **`obf!` / `obf_str!`** compile-time XOR-obfuscated string literals;
  decode to zero-on-drop stack buffers.
- **Optional syscall SSN resolver** — `DirectResolver` (unhooked stubs),
  `HalosGateResolver`, `TartarusGateResolver`, plus `syscall_site` / gadget.
- **Optional process-wide `DynApi`** behind a hand-rolled spinlock.
- **Optional `#[no_mangle]` mem intrinsics** for `/NODEFAULTLIB` builds.
- **`no_std`**, x86_64 only (uses `gs:[0x60]` for PEB access).

## Cargo features

| feature      | effect                                                     |
|--------------|------------------------------------------------------------|
| `salt`       | Per-build random `u32` mixed into djb2 + obf keystream.    |
| `syscalls`   | `DirectResolver` + Halo's Gate + Tartarus Gate SSN resolvers |
| `global`     | Process-wide `DynApi` behind a spinlock (`resolve_global!`)|
| `intrinsics` | Pure-Rust `memcpy`/`memmove`/`memset`/`memcmp`.            |

## Usage

```rust
use rs_ldr::{resolve_api, winapi_type, DynApi};

winapi_type!(GetTickCount_t = fn() -> u32);

fn main() {
    let mut api = DynApi::new();
    unsafe {
        let f: GetTickCount_t =
            resolve_api!(api, "kernel32.dll" :: "GetTickCount" as GetTickCount_t)
                .expect("resolve");
        println!("{}", f());
    }
}
```

### String obfuscation

```rust
use rs_ldr::{obf, obf_str, DynApi};

// Bytes — DynApi::load takes &[u8]:
let mut api = DynApi::new();
let name = obf!("kernel32.dll").decoded();
let k32 = unsafe { api.load(&name) }.unwrap();

// Scoped &str, zeroized at block end:
obf_str!(path = "C:\\Windows\\System32\\ntdll.dll", {
    open_it(path);
});
```

Encoded bytes live in `.rodata`; decoded plaintext lives on the stack
inside an `ObfBuf<N>` that `write_volatile`-zeroes itself on `Drop`.
This defeats `strings` / IDA string window / YARA text signatures — it
does not defend against a live debugger or memory dump.

### Syscalls

```rust
use rs_ldr::{hash_ci, ssn, syscall_site, DynApi};
use rs_ldr::syscalls::{DirectResolver, HalosGateResolver, SyscallResolver};

let mut api = DynApi::new();
let ntdll = api.get(hash_ci!("ntdll.dll")).unwrap();

let mut r = DirectResolver::new();
unsafe { r.extract(ntdll); }

let ssn = ssn!(r, "NtOpenProcess").expect("resolve");
let site = syscall_site!(r, "NtOpenProcess");

let mut halo = HalosGateResolver::new();
unsafe { halo.extract(ntdll); }
```

## Examples

```
cargo run --example demo
cargo run --example quiet_demo
cargo run --example syscall_demo --features syscalls
cargo run --example global_demo --features global
```

## Target

Windows x86_64 only. The PEB walk uses `gs:[0x60]`; adding x86 or ARM64
support means replacing that block and the LDR offsets. PRs welcome.
