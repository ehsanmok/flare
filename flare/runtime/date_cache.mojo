"""Per-worker monotonic Date-header cache."""

from std.ffi import c_int, external_call
from std.memory import Pointer, stack_allocation
from std.sys.info import CompilationTarget


comptime _IMF_FIXDATE_LEN: Int = 29

comptime _SECS_PER_DAY: Int = 86400

# Linux CLOCK_REALTIME_COARSE (5) reads the kernel vDSO coarse wall-clock page
# (~3 ns, ~1-4 ms resolution — far finer than the 1-second HTTP Date header).
# macOS lacks CLOCK_REALTIME_COARSE, so fall back to CLOCK_REALTIME (0).
comptime _CLOCK_DATE: c_int = c_int(
    0
) if CompilationTarget.is_macos() else c_int(5)

comptime _OK200_DATE_PREFIX: StaticString = "HTTP/1.1 200 OK\r\nDate: "
comptime _OK200_PREFIX_LEN: Int = 17
comptime _DATE_HDR_OFFSET: Int = 17
comptime _DATE_VAL_OFFSET: Int = 23
comptime _DATE_LINE_LEN: Int = 37  # "Date: " (6) + 29 + "\r\n" (2)
comptime _OK200_DATE_LEN: Int = 54  # 17 + 37


# ── Public civil-date math (single source of truth) ──────────────────────────
#
# Three modules carried their own
# Howard Hinnant civil-from-days / days-from-civil identities --
# the inverse for IMF-fixdate (here), the forward for HTTP-date
def civil_to_unix_seconds(
    y: Int, m: Int, d: Int, hh: Int, mm: Int, ss: Int
) -> Int:
    """Return Unix epoch seconds for ``(y, m, d, hh, mm, ss)`` UTC."""
    var year = y - (1 if m <= 2 else 0)
    var era = year // 400  # floor division: no negative-year adjustment
    var yoe = year - era * 400  # [0, 399]
    var month_shifted = m + (9 if m <= 2 else -3)  # [0, 11]
    var doy = (153 * month_shifted + 2) // 5 + d - 1  # [0, 365]
    var doe = yoe * 365 + yoe // 4 - yoe // 100 + doy  # [0, 146096]
    var days_since_epoch = era * 146097 + doe - 719468
    return days_since_epoch * _SECS_PER_DAY + hh * 3600 + mm * 60 + ss


@fieldwise_init
struct CivilTime(Copyable):
    """Civil (Gregorian) date-time + day-of-week derived from a Unix epoch second.
    """

    var year: Int
    var month: Int
    var day: Int
    var hour: Int
    var minute: Int
    var second: Int
    var day_of_week: Int


def unix_seconds_to_civil(unix_secs: Int) -> CivilTime:
    """Decompose a Unix epoch second into a :class:`CivilTime`."""
    var days = unix_secs // _SECS_PER_DAY
    var sod = unix_secs - days * _SECS_PER_DAY  # second-of-day
    var hh = sod // 3600
    var mm = (sod % 3600) // 60
    var ss = sod % 60

    # Day-of-week. Unix epoch (1970-01-01) was a Thursday → dow_offset=4.
    var dow_raw = (days + 4) % 7
    if dow_raw < 0:
        dow_raw += 7

    days = days + 719468
    var era = days // 146097  # floor division: no negative-day adjustment
    var doe = days - era * 146097  # [0, 146096]
    var yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    var y = yoe + era * 400
    var doy = doe - (365 * yoe + yoe // 4 - yoe // 100)  # [0, 365]
    var mp = (5 * doy + 2) // 153  # [0, 11]
    var d = doy - (153 * mp + 2) // 5 + 1  # [1, 31]
    var m = mp + 3 if mp < 10 else mp - 9  # [1, 12]
    if m <= 2:
        y += 1

    return CivilTime(
        year=y,
        month=m,
        day=d,
        hour=hh,
        minute=mm,
        second=ss,
        day_of_week=dow_raw,
    )


@always_inline
def _day_of_week_short(dow: Int) -> SIMD[DType.uint8, 4]:
    """Return the 3-byte short weekday name + a trailing comma byte for ``dow`` (0=Sun ... 6=Sat).
    """
    if dow == 0:
        return SIMD[DType.uint8, 4](
            UInt8(83), UInt8(117), UInt8(110), UInt8(44)
        )  # 'S','u','n',','
    elif dow == 1:
        return SIMD[DType.uint8, 4](
            UInt8(77), UInt8(111), UInt8(110), UInt8(44)
        )  # 'M','o','n',','
    elif dow == 2:
        return SIMD[DType.uint8, 4](
            UInt8(84), UInt8(117), UInt8(101), UInt8(44)
        )  # 'T','u','e',','
    elif dow == 3:
        return SIMD[DType.uint8, 4](
            UInt8(87), UInt8(101), UInt8(100), UInt8(44)
        )  # 'W','e','d',','
    elif dow == 4:
        return SIMD[DType.uint8, 4](
            UInt8(84), UInt8(104), UInt8(117), UInt8(44)
        )  # 'T','h','u',','
    elif dow == 5:
        return SIMD[DType.uint8, 4](
            UInt8(70), UInt8(114), UInt8(105), UInt8(44)
        )  # 'F','r','i',','
    else:
        return SIMD[DType.uint8, 4](
            UInt8(83), UInt8(97), UInt8(116), UInt8(44)
        )  # 'S','a','t',','


@always_inline
def _month_short(m: Int) -> SIMD[DType.uint8, 4]:
    """Return the 3-byte short month name + trailing space for month ``m`` (1=Jan ... 12=Dec).
    """
    if m == 1:
        return SIMD[DType.uint8, 4](
            UInt8(74), UInt8(97), UInt8(110), UInt8(32)
        )  # 'J','a','n',' '
    elif m == 2:
        return SIMD[DType.uint8, 4](
            UInt8(70), UInt8(101), UInt8(98), UInt8(32)
        )  # 'F','e','b',' '
    elif m == 3:
        return SIMD[DType.uint8, 4](
            UInt8(77), UInt8(97), UInt8(114), UInt8(32)
        )  # 'M','a','r',' '
    elif m == 4:
        return SIMD[DType.uint8, 4](
            UInt8(65), UInt8(112), UInt8(114), UInt8(32)
        )  # 'A','p','r',' '
    elif m == 5:
        return SIMD[DType.uint8, 4](
            UInt8(77), UInt8(97), UInt8(121), UInt8(32)
        )  # 'M','a','y',' '
    elif m == 6:
        return SIMD[DType.uint8, 4](
            UInt8(74), UInt8(117), UInt8(110), UInt8(32)
        )  # 'J','u','n',' '
    elif m == 7:
        return SIMD[DType.uint8, 4](
            UInt8(74), UInt8(117), UInt8(108), UInt8(32)
        )  # 'J','u','l',' '
    elif m == 8:
        return SIMD[DType.uint8, 4](
            UInt8(65), UInt8(117), UInt8(103), UInt8(32)
        )  # 'A','u','g',' '
    elif m == 9:
        return SIMD[DType.uint8, 4](
            UInt8(83), UInt8(101), UInt8(112), UInt8(32)
        )  # 'S','e','p',' '
    elif m == 10:
        return SIMD[DType.uint8, 4](
            UInt8(79), UInt8(99), UInt8(116), UInt8(32)
        )  # 'O','c','t',' '
    elif m == 11:
        return SIMD[DType.uint8, 4](
            UInt8(78), UInt8(111), UInt8(118), UInt8(32)
        )  # 'N','o','v',' '
    else:
        return SIMD[DType.uint8, 4](
            UInt8(68), UInt8(101), UInt8(99), UInt8(32)
        )  # 'D','e','c',' '


@always_inline
def _write_two_digits(
    p: Pointer[UInt8, _], offset: Int, n: Int
) where type_of(p).mut:
    debug_assert[assert_mode="safe"](
        offset >= 0 and offset + 2 <= _IMF_FIXDATE_LEN,
        "_write_two_digits: offset out of range; got ",
        offset,
    )
    debug_assert[assert_mode="safe"](
        n >= 0 and n < 100,
        "_write_two_digits: n must be in 0..=99; got ",
        n,
    )
    p.unsafe_offset(offset).unsafe_write(UInt8(48 + n // 10))
    p.unsafe_offset(offset + 1).unsafe_write(UInt8(48 + n % 10))


@always_inline
def _write_four_digits(
    p: Pointer[UInt8, _], offset: Int, n: Int
) where type_of(p).mut:
    debug_assert[assert_mode="safe"](
        offset >= 0 and offset + 4 <= _IMF_FIXDATE_LEN,
        "_write_four_digits: offset out of range; got ",
        offset,
    )
    debug_assert[assert_mode="safe"](
        n >= 0 and n < 10000,
        "_write_four_digits: n must be in 0..=9999; got ",
        n,
    )
    var thousands = n // 1000
    var hundreds = (n % 1000) // 100
    var tens = (n % 100) // 10
    var ones = n % 10
    p.unsafe_offset(offset).unsafe_write(UInt8(48 + thousands))
    p.unsafe_offset(offset + 1).unsafe_write(UInt8(48 + hundreds))
    p.unsafe_offset(offset + 2).unsafe_write(UInt8(48 + tens))
    p.unsafe_offset(offset + 3).unsafe_write(UInt8(48 + ones))


@always_inline
def _realtime_seconds() -> Int:
    var ts = Array[Int64, 2](fill=Int64(0))
    var rc = external_call["clock_gettime", c_int](
        _CLOCK_DATE,
        ts.unsafe_ptr().unsafe_bitcast[NoneType](),
    )
    debug_assert[assert_mode="safe"](
        Int(rc) == 0, "clock_gettime failed; rc=", Int(rc)
    )
    return Int(ts.unsafe_ptr()[unsafe_offset=0])


def _format_imf_fixdate(
    unix_secs: Int, p: Pointer[UInt8, _]
) where type_of(p).mut:
    var ct = unix_seconds_to_civil(unix_secs)

    # "Day, " (4-byte day-of-week + comma at offset 3, then a space at 4).
    var dow_simd = _day_of_week_short(ct.day_of_week)
    p.unsafe_offset(0).unsafe_write(dow_simd[0])
    p.unsafe_offset(1).unsafe_write(dow_simd[1])
    p.unsafe_offset(2).unsafe_write(dow_simd[2])
    p.unsafe_offset(3).unsafe_write(dow_simd[3])
    p.unsafe_offset(4).unsafe_write(UInt8(32))  # space

    _write_two_digits(p, 5, ct.day)
    p.unsafe_offset(7).unsafe_write(UInt8(32))  # space

    var mon_simd = _month_short(ct.month)
    p.unsafe_offset(8).unsafe_write(mon_simd[0])
    p.unsafe_offset(9).unsafe_write(mon_simd[1])
    p.unsafe_offset(10).unsafe_write(mon_simd[2])
    p.unsafe_offset(11).unsafe_write(mon_simd[3])  # trailing space

    _write_four_digits(p, 12, ct.year)
    p.unsafe_offset(16).unsafe_write(UInt8(32))

    _write_two_digits(p, 17, ct.hour)
    p.unsafe_offset(19).unsafe_write(UInt8(58))  # ':'
    _write_two_digits(p, 20, ct.minute)
    p.unsafe_offset(22).unsafe_write(UInt8(58))
    _write_two_digits(p, 23, ct.second)
    p.unsafe_offset(25).unsafe_write(UInt8(32))
    p.unsafe_offset(26).unsafe_write(UInt8(71))  # 'G'
    p.unsafe_offset(27).unsafe_write(UInt8(77))  # 'M'
    p.unsafe_offset(28).unsafe_write(UInt8(84))  # 'T'


struct DateCache(Movable):
    """Per-worker inline IMF-fixdate cache (zero heap allocation)."""

    # Inline buffer layout (54 bytes used):
    #   [0..17):  "HTTP/1.1 200 OK\r\n"
    #   [17..23): "Date: "
    #   [23..52): "<29-byte IMF-fixdate>"
    #   [52..54): "\r\n"
    var _buf: Array[UInt8, 64]
    var _epoch_second: Int

    def __init__(out self):
        """Construct a primed cache rendered for the current second."""
        self._buf = Array[UInt8, 64](fill=UInt8(0))
        var dst = self._buf.unsafe_ptr()
        var pre = _OK200_DATE_PREFIX.unsafe_ptr()
        for i in range(_DATE_VAL_OFFSET):
            dst.unsafe_offset(i).unsafe_write(pre[unsafe_offset=i])
        dst.unsafe_offset(52).unsafe_write(UInt8(13))
        dst.unsafe_offset(53).unsafe_write(UInt8(10))
        self._epoch_second = -1
        self.refresh()

    @always_inline
    def refresh(mut self):
        """Re-render the buffer iff the wall-clock second has advanced."""
        var now = _realtime_seconds()
        if now == self._epoch_second:
            return
        self._epoch_second = now
        _format_imf_fixdate(
            now, self._buf.unsafe_ptr().unsafe_offset(_DATE_VAL_OFFSET)
        )

    @always_inline
    def current_bytes(self) -> Span[UInt8, origin_of(self._buf)]:
        """Return a borrow over the cached 29-byte IMF-fixdate buffer."""
        return Span[UInt8, origin_of(self._buf)](
            unsafe_ptr=self._buf.unsafe_ptr().unsafe_offset(_DATE_VAL_OFFSET),
            length=_IMF_FIXDATE_LEN,
        )

    @always_inline
    def date_line_bytes(self) -> Span[UInt8, origin_of(self._buf)]:
        """Return the pre-assembled 37-byte ``Date: <IMF-fixdate>\\r\\n`` line.
        """
        return Span[UInt8, origin_of(self._buf)](
            unsafe_ptr=self._buf.unsafe_ptr().unsafe_offset(_DATE_HDR_OFFSET),
            length=_DATE_LINE_LEN,
        )

    @always_inline
    def ok200_date_bytes(self) -> Span[UInt8, origin_of(self._buf)]:
        """Return the pre-assembled 54-byte ``HTTP/1.1 200 OK\\r\\nDate: ...\\r\\n`` prefix.
        """
        return Span[UInt8, origin_of(self._buf)](
            unsafe_ptr=self._buf.unsafe_ptr(),
            length=_OK200_DATE_LEN,
        )

    def current_string(self) -> String:
        """Return a freshly-allocated ``String`` copy of the cached IMF-fixdate.
        """
        return String(unsafe_from_utf8=self.current_bytes())

    def epoch_second(self) -> Int:
        """Return the Unix-epoch second the buffer is currently rendered for, or ``-1`` if the cache has not been refreshed.
        """
        return self._epoch_second
