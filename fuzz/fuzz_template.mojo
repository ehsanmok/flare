"""Fuzz harness: HTML template engine (compile + render).

Compiles arbitrary bytes as template source against a declared record
field set and, on success, renders it both to a ``String`` and into a
caller-owned ``List[UInt8]`` against a small context with strings, a
string list and a record list. Malformed templates must raise
``TemplateError`` (an expected rejection); the compiler + renderer must
never panic or read out of bounds on adversarial ``{{ ... }}`` /
``{% ... %}`` framing, dotted field access, ``| safe``, or the
source/nesting/output caps.

Run:
    pixi run fuzz-template
"""

from mozz import fuzz, FuzzConfig

from flare.http.template import Template, TemplateContext, TemplateRecord


def target(data: List[UInt8]) raises:
    """Compile ``data`` as a template, then render it."""
    var s = String(capacity_bytes=len(data) + 1)
    for i in range(len(data)):
        s += chr(Int(data[i]))
    var fields = List[String]()
    fields.append(String("id"))
    fields.append(String("message"))
    fields.append(String("show"))
    try:
        var t = Template.compile(s, fields)
        var ctx = TemplateContext()
        ctx.set("name", "world")
        ctx.set("title", "<b>hi</b>")
        ctx.set("n", "3")
        var items = List[String]()
        items.append("a<b")
        items.append("c&d")
        ctx.set_list("items", items)
        var rows = List[TemplateRecord]()
        var row = TemplateRecord()
        row.set(String("id"), String("1"))
        row.set(String("message"), String("<script>x</script>"))
        row.set(String("show"), String("yes"))
        rows.append(row^)
        ctx.set_records(String("fortunes"), rows)
        _ = t.render(ctx)
        var out = List[UInt8]()
        t.render_into(ctx, out)
    except:
        pass  # TemplateError is an expected rejection


def main() raises:
    print("[mozz] fuzzing Template.compile()/render()/render_into()...")

    var seeds = List[List[UInt8]]()

    def _bytes(s: StringLiteral) -> List[UInt8]:
        var b = s.as_bytes()
        var out = List[UInt8](capacity=len(b))
        for i in range(len(b)):
            out.append(b[i])
        return out^

    seeds.append(_bytes("Hello {{ name }}!"))
    seeds.append(_bytes("{{ title }}"))
    seeds.append(_bytes("{% if n %}yes{% endif %}"))
    seeds.append(_bytes("{% for x in items %}{{ x }}{% endfor %}"))
    seeds.append(
        _bytes("{% for f in fortunes %}{{ f.id }}={{ f.message }}{% endfor %}")
    )
    seeds.append(
        _bytes("{% for f in fortunes %}{{ f.message | safe }}{% endfor %}")
    )
    seeds.append(
        _bytes(
            "{% for f in fortunes %}{% if f.show %}{{ f.id }}{% endif %}"
            "{% endfor %}"
        )
    )
    seeds.append(_bytes("{{ f.nonexistent }}"))
    seeds.append(_bytes("{% block a %}default{% endblock %}"))
    seeds.append(_bytes("{{ unterminated"))
    seeds.append(_bytes("{% %}"))
    seeds.append(_bytes("{{}}"))
    seeds.append(_bytes(""))

    fuzz(
        target,
        FuzzConfig(
            max_runs=200_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/template",
            corpus_dir="fuzz/corpus/template",
            max_input_len=1024,
        ),
        seeds,
    )
