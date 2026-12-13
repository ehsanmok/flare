"""Canonical FFI dylib path resolver shared across :mod:`flare`."""

from std.os import getenv
from std.ffi import OwnedDLHandle, _get_global
from std.memory import Layout, OptionalPointer, Pointer, alloc


def dl_sym[
    FT: TrivialRegisterPassable
](lib: OwnedDLHandle, name: String) raises -> FT:
    """Look up a C-ABI function symbol as a plain callable value."""
    var opt = lib.get_symbol[FT](name)
    if not opt:
        raise Error("flare: FFI symbol not found: " + name)
    var addr: Int = Int(opt.value())
    return Pointer(to=addr).unsafe_bitcast[FT]()[]


def _lib_in(dir: String, name: String) -> String:
    var out = String("")
    out += dir
    out += "/libflare_"
    out += name
    out += ".so"
    return out^


def find_flare_lib(name: String) -> String:
    """Return the path to ``libflare_<name>.so``."""
    var dir = getenv("FLARE_LIB_DIR", "")
    if dir.startswith("/"):
        return _lib_in(dir, name)
    var prefix = getenv("CONDA_PREFIX", "")
    if prefix.startswith("/"):
        var lib_dir = String("")
        lib_dir += prefix
        lib_dir += "/lib"
        return _lib_in(lib_dir, name)
    var bare = String("")
    bare += "libflare_"
    bare += name
    bare += ".so"
    return bare^


def _pinned_init[
    name: StaticString
]() -> OptionalPointer[NoneType, UntrackedOrigin[mut=True]]:
    try:
        var lib = OwnedDLHandle(find_flare_lib(name))
        var cell = alloc(Layout[OwnedDLHandle](count=1)).unsafe_leak()
        cell.unsafe_write(lib^)
        return Pointer[NoneType, UntrackedOrigin[mut=True]](
            unsafe_from_address=Int(cell)
        )
    except:
        return OptionalPointer[NoneType, UntrackedOrigin[mut=True]]()


def _pinned_keep(p: OptionalPointer[NoneType, UntrackedOrigin[mut=True]]):
    pass


def pinned_flare_lib[
    name: StaticString
]() raises -> Pointer[OwnedDLHandle, MutUntrackedOrigin]:
    """The process-wide handle to ``libflare_<name>.so``, opened once."""
    var p = _get_global[
        "flare_dylib_" + name, _pinned_init[name], _pinned_keep
    ]()
    if not p:
        raise Error("flare: cannot load libflare_" + String(name) + ".so")
    return Pointer[OwnedDLHandle, MutUntrackedOrigin](
        unsafe_from_address=Int(p.value())
    )
