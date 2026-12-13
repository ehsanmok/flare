#!/usr/bin/env python3
"""Verify every mutation patch in fuzz/revert/*.patch breaks its paired test.

Each patch in fuzz/revert/ reintroduces one fixed defect against HEAD.
This runner creates isolated detached git worktrees at HEAD (so the
developer's live working tree is never modified), applies each patch,
runs its paired deterministic property test, and asserts that:
  1. ``git apply`` succeeds cleanly against HEAD.
  2. The paired property test FAILS at runtime with a test failure
     (Unhandled exception / assertion / Error — never a missing library
     or compilation crash).

Run:
    pixi run verify-reverts
    pixi run verify-reverts <patch_name> ...
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REVERT_DIR = ROOT / "fuzz" / "revert"

# Map each revert patch filename to the deterministic property test that
# MUST fail when that defect is reintroduced.
PATCH_TESTS: dict[str, str] = {
    "grpc-decompression-call-budget.patch": (
        "tests/grpc/test_grpc_decompression_budget.mojo"
    ),
    "grpc-handler-raise-redaction.patch": (
        "tests/grpc/test_grpc_handler_raise_redaction.mojo"
    ),
    "grpc-message-percent-encoding.patch": (
        "tests/grpc/test_grpc_status_message_property.mojo"
    ),
    "grpc-te-trailers-case.patch": (
        "tests/grpc/test_grpc_te_trailers_token.mojo"
    ),
    "grpc-unary-driver-typed-errors.patch": (
        "tests/grpc/test_grpc_unary_outcome_property.mojo"
    ),
    "h1-chunked-line-cap-segmentation.patch": (
        "tests/http/test_h1_framing_invariants_property.mojo"
    ),
    "h1-client-bare-lf-head.patch": (
        "tests/http/test_h1_framing_invariants_property.mojo"
    ),
    "h1-client-status-three-digits.patch": (
        "tests/http/test_h1_framing_invariants_property.mojo"
    ),
    "h1-connection-option-list.patch": (
        "tests/http/test_h1_framing_invariants_property.mojo"
    ),
    "h2-conn-recv-window.patch": (
        "tests/http2/test_h2_state_machine_property.mojo"
    ),
    "h2-content-length-conflict.patch": (
        "tests/http2/test_hpack_invariants_property.mojo"
    ),
    "h2-goaway-short-frame-size.patch": (
        "tests/http2/test_h2_state_machine_property.mojo"
    ),
    "h2-header-name-colon-nonascii.patch": (
        "tests/http2/test_hpack_invariants_property.mojo"
    ),
    "h2-hpack-decode-budget-last-field.patch": (
        "tests/http2/test_hpack_invariants_property.mojo"
    ),
    "h2-max-concurrent-zero.patch": (
        "tests/http2/test_h2_state_machine_property.mojo"
    ),
    "h2-preface-first-frame-settings.patch": (
        "tests/http2/test_h2_state_machine_property.mojo"
    ),
    "http-cache-control-delta-seconds-overflow.patch": (
        "tests/http/test_cache_control_delta_seconds_property.mojo"
    ),
    "http-fs-range-atol.patch": (
        "tests/http/test_fs_range_and_cstr_property.mojo"
    ),
    "http-negotiate-encoding-wildcard.patch": (
        "tests/http/test_http_url_middleware_property.mojo"
    ),
    "http-ratelimit-refill-overflow.patch": (
        "tests/http/test_http_url_middleware_property.mojo"
    ),
    "http-redirect-network-path.patch": (
        "tests/http/test_http_url_middleware_property.mojo"
    ),
    "http-url-userinfo-last-at.patch": (
        "tests/http/test_http_url_middleware_property.mojo"
    ),
    "net-ipv6-multicast-ff00.patch": (
        "tests/runtime/test_runtime_net_tls_invariants_property.mojo"
    ),
    "qpack-decoded-field-section-cap.patch": (
        "tests/quic/test_quic_qpack_invariants_property.mojo"
    ),
    "quic-0rtt-budget-overflow.patch": (
        "tests/quic/test_quic_0rtt_replay_property.mojo"
    ),
    "quic-server-reject-handshake-done.patch": (
        "tests/quic/test_quic_qpack_invariants_property.mojo"
    ),
    "quic-tp-max-streams-bound.patch": (
        "tests/quic/test_quic_qpack_invariants_property.mojo"
    ),
    "runtime-bufferpool-undersized-handle.patch": (
        "tests/runtime/test_runtime_net_tls_invariants_property.mojo"
    ),
    "runtime-civil-era-floor-div.patch": (
        "tests/runtime/test_runtime_net_tls_invariants_property.mojo"
    ),
    "runtime-timerwheel-overflow-cap.patch": (
        "tests/runtime/test_runtime_net_tls_invariants_property.mojo"
    ),
    "tls-mtls-ca-bundle-guard.patch": (
        "tests/runtime/test_runtime_net_tls_invariants_property.mojo"
    ),
    "ws-frame-reserved-opcode.patch": (
        "tests/ws/test_ws_protocol_invariants_property.mojo"
    ),
    "ws-handshake-key-validation.patch": (
        "tests/ws/test_ws_protocol_invariants_property.mojo"
    ),
    "ws-pmd-window-bits.patch": (
        "tests/ws/test_ws_pmd_negotiation_property.mojo"
    ),
    "ws-protocol-unmasked-frame.patch": (
        "tests/ws/test_ws_protocol_invariants_property.mojo"
    ),
    "ws-protocol-utf8-text.patch": (
        "tests/ws/test_ws_protocol_invariants_property.mojo"
    ),
}

# Failure markers proving the test compiled, ran, and actually tripped an
# assertion/exception rather than failing on a missing dylib or CLI error.
RUNTIME_FAILURE_MARKERS = (
    "Unhandled exception",
    "AssertionError",
    "assertion failed",
    "FAIL",
)

BAD_FAILURE_MARKERS = (
    "cannot open shared object",
    "No such file or directory",
    "error: cannot parse",
    "error: unable to locate module",
)


def _run(
    cmd: list[str], cwd: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        text=True,
        capture_output=True,
        check=False,
    )


def _link_ffi_shims(wt_dir: Path) -> None:
    for rel_dir in (Path("flare/tls/ffi"), Path("flare/http/ffi")):
        src_d = ROOT / rel_dir
        dst_d = wt_dir / rel_dir
        if not src_d.exists() or not dst_d.exists():
            continue
        for pat in ("*.so*", "*.dylib"):
            for so in src_d.glob(pat):
                target = dst_d / so.name
                if not target.exists():
                    os.symlink(so, target)


def _verify_one(name: str, mojo_bin: str) -> tuple[str, bool, str]:
    patch_path = REVERT_DIR / name
    test_rel = PATCH_TESTS[name]
    wt_dir = Path(tempfile.mkdtemp(prefix=f"flare-revert-{name[:16]}-"))
    try:
        add = _run(
            ["git", "worktree", "add", "--detach", str(wt_dir), "HEAD"],
            cwd=ROOT,
        )
        if add.returncode != 0:
            return (name, False, f"git worktree add failed: {add.stderr.strip()}")

        _link_ffi_shims(wt_dir)

        apply_res = _run(["git", "apply", str(patch_path)], cwd=wt_dir)
        if apply_res.returncode != 0:
            return (name, False, f"git apply failed: {apply_res.stderr.strip()}")

        test_res = _run(
            [mojo_bin, "-I", str(wt_dir), str(ROOT / test_rel)], cwd=wt_dir
        )
        combined = (test_res.stdout or "") + "\n" + (test_res.stderr or "")

        if test_res.returncode == 0:
            return (name, False, f"{test_rel} PASSED with defect reintroduced!")

        for bad in BAD_FAILURE_MARKERS:
            if bad in combined:
                return (
                    name,
                    False,
                    f"{test_rel} failed due to harness/env error ({bad}):\n"
                    + combined.strip()[:400],
                )

        if not any(m in combined for m in RUNTIME_FAILURE_MARKERS):
            return (
                name,
                False,
                f"{test_rel} exited {test_res.returncode} without a runtime "
                f"assertion/exception marker:\n{combined.strip()[:400]}",
            )

        return (name, True, f"caught by {test_rel}")
    finally:
        _run(["git", "worktree", "remove", "--force", str(wt_dir)], cwd=ROOT)
        shutil.rmtree(wt_dir, ignore_errors=True)


def main(argv: list[str]) -> int:
    all_patches = sorted(p.name for p in REVERT_DIR.glob("*.patch"))
    unmapped = [p for p in all_patches if p not in PATCH_TESTS]
    if unmapped:
        print(
            "ERROR: unmapped revert patch(es) in fuzz/revert/:",
            ", ".join(unmapped),
            file=sys.stderr,
        )
        return 2

    selected = argv if argv else all_patches
    for name in selected:
        if name not in PATCH_TESTS:
            print(f"ERROR: unknown patch {name}", file=sys.stderr)
            return 2

    mojo_bin = shutil.which("mojo")
    if not mojo_bin:
        print(
            "ERROR: mojo not in PATH; run via `pixi run verify-reverts`",
            file=sys.stderr,
        )
        return 2

    workers = min(4, len(selected))
    failures = 0
    results: dict[str, tuple[bool, str]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(_verify_one, name, mojo_bin): name for name in selected}
        for fut in as_completed(futs):
            name, ok, msg = fut.result()
            results[name] = (ok, msg)
            tag = "OK  " if ok else "FAIL"
            print(f"{tag}  {name}  -> {msg}", flush=True)
            if not ok:
                failures += 1

    print(
        f"\nverify-reverts: {len(selected) - failures}/{len(selected)} caught",
        flush=True,
    )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
